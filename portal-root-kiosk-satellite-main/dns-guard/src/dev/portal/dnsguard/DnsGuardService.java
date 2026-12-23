package dev.portal.dnsguard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class DnsGuardService extends VpnService {
    private static final String TAG = "PortalDnsGuard";
    private static final String CHANNEL_ID = "dns-guard";
    private static final int NOTIFICATION_ID = 1;
    private static final String SESSION_NAME = "OpenPortal DNS guard";
    static final String ACTION_STOP = "dev.portal.dnsguard.action.STOP";
    // Only the DNS server's address is routed into the tunnel, so every other packet stays outside.
    private static final String DNS_SERVER_ADDRESS = "10.9.0.2";
    // The tunnel's own address must differ from the DNS server's, because the kernel answers packets to a local address itself and the tunnel never sees them.
    private static final String TUNNEL_ADDRESS = "10.9.0.1";
    private static final String TUNNEL_ADDRESS_V6 = "fd00:1:fd00:1:fd00:1:fd00:1";
    // Matched exactly, ignoring case and any trailing dot; subdomains of these names are not blocked.
    private static final List<String> BLOCKED_NAMES = Collections.unmodifiableList(
            Arrays.asList("graph.facebook.com", "portalupdates.facebook.com"));
    private static final Set<String> BLOCKED_LOOKUP = new HashSet<>(BLOCKED_NAMES);
    private static final List<InetAddress> FALLBACK_UPSTREAMS = parseAddresses("8.8.8.8", "1.1.1.1");
    static final String MODE_BLOCK = "block";
    static final String MODE_ALLOW = "allow";
    static final String MODE_REDIRECT = "redirect";
    private static final String PREFS_NAME = "dns-guard";
    private static final String PREF_MODE = "mode";
    private static final String PREF_TARGET = "target";
    private static final int REDIRECT_TTL_SECONDS = 60;
    private static final int DNS_TYPE_A = 1;
    private static final int DNS_CLASS_IN = 1;
    private static final int DNS_NAME_POINTER = 0xC00C;
    private static final int NOERROR_RCODE = 0;
    private static final int DNS_PORT = 53;
    private static final int IPV4_HEADER_LENGTH = 20;
    private static final int UDP_HEADER_LENGTH = 8;
    private static final int DNS_HEADER_LENGTH = 12;
    private static final int MAX_NAME_LENGTH = 253;
    private static final int BUFFER_SIZE = 4096;
    private static final int UPSTREAM_TIMEOUT_MS = 2000;
    private static final int IDLE_PAUSE_MS = 20;
    private static final int WORKER_COUNT = 4;
    private static final int WORKER_QUEUE_CAPACITY = 32;
    private static final int NXDOMAIN_RCODE = 3;
    private static final int DNS_FLAG_RESPONSE = 0x8000;
    private static final int DNS_FLAG_OPCODE = 0x7800;
    private static final int DNS_FLAG_RECURSION_DESIRED = 0x0100;
    private static final int DNS_FLAG_RECURSION_AVAILABLE = 0x0080;

    interface Listener {
        void onGuardStateChanged();
    }

    private static volatile boolean active;
    private static volatile List<InetAddress> upstreams = Collections.emptyList();
    private static volatile Listener listener;

    private final Object tunnelLock = new Object();

    private volatile ParcelFileDescriptor tunnel;
    private Thread reader;
    private ThreadPoolExecutor workers;
    private ConnectivityManager connectivity;
    private ConnectivityManager.NetworkCallback networkCallback;
    private SharedPreferences preferences;
    private SharedPreferences.OnSharedPreferenceChangeListener preferenceListener;

    static boolean isRunning() {
        return active;
    }

    static List<String> blockedNames() {
        return BLOCKED_NAMES;
    }

    static List<String> upstreamAddresses() {
        return addresses(upstreams);
    }

    static List<String> networkDnsServerAddresses(Context context) {
        return addresses(readNetworkDnsServers(context));
    }

    static void setListener(Listener value) {
        listener = value;
    }

    static Settings readSettings(Context context) {
        SharedPreferences values = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String mode = values.getString(PREF_MODE, MODE_BLOCK);
        Inet4Address target = parseTarget(values.getString(PREF_TARGET, ""));
        if (MODE_ALLOW.equals(mode)) {
            return new Settings(MODE_ALLOW, target);
        }
        if (MODE_REDIRECT.equals(mode) && target != null) {
            return new Settings(MODE_REDIRECT, target);
        }
        return new Settings(MODE_BLOCK, target);
    }

    // The mode the guard was last switched to, or null when it was never switched on.
    static String storedMode(Context context) {
        SharedPreferences values = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return values.contains(PREF_MODE) ? values.getString(PREF_MODE, MODE_BLOCK) : null;
    }

    // A null value leaves that setting as it is, so a caller can change just one of the two.
    static void writeSettings(Context context, String mode, String target) {
        SharedPreferences.Editor editor =
                context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit();
        if (mode != null) {
            editor.putString(PREF_MODE, mode);
        }
        if (target != null) {
            editor.putString(PREF_TARGET, target);
        }
        if (!editor.commit()) {
            Log.w(TAG, "could not save the guard settings");
        }
    }

    private static Inet4Address parseTarget(String literal) {
        if (literal == null) {
            return null;
        }
        String[] parts = literal.trim().split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] address = new byte[4];
        for (int index = 0; index < parts.length; index++) {
            if (!isByteValue(parts[index])) {
                return null;
            }
            address[index] = (byte) Integer.parseInt(parts[index]);
        }
        try {
            return (Inet4Address) InetAddress.getByAddress(address);
        } catch (UnknownHostException error) {
            return null;
        }
    }

    private static boolean isByteValue(String part) {
        if (part.isEmpty() || part.length() > 3) {
            return false;
        }
        for (int index = 0; index < part.length(); index++) {
            char digit = part.charAt(index);
            if (digit < '0' || digit > '9') {
                return false;
            }
        }
        return Integer.parseInt(part) <= 255;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopGuard();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        startForeground(NOTIFICATION_ID, buildNotification());
        if (active) {
            return START_STICKY;
        }
        registerNetworkCallback();
        registerPreferenceListener();
        refreshUpstreams();
        if (!establishTunnel()) {
            stopGuard();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        startWorkers();
        startReader();
        notifyStateChanged();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        stopGuard();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopGuard();
        stopForeground(true);
        super.onDestroy();
    }

    private boolean establishTunnel() {
        Builder builder = new Builder();
        builder.addAddress(TUNNEL_ADDRESS, 32);
        builder.addDnsServer(DNS_SERVER_ADDRESS);
        builder.addRoute(DNS_SERVER_ADDRESS, 32);
        builder.addAddress(TUNNEL_ADDRESS_V6, 128);
        builder.setSession(SESSION_NAME);
        ParcelFileDescriptor established = null;
        try {
            established = builder.establish();
        } catch (RuntimeException error) {
            Log.w(TAG, "could not establish the tunnel", error);
        }
        if (established == null) {
            return false;
        }
        synchronized (tunnelLock) {
            tunnel = established;
        }
        active = true;
        return true;
    }

    private void stopGuard() {
        active = false;
        synchronized (tunnelLock) {
            ParcelFileDescriptor current = tunnel;
            tunnel = null;
            if (current != null) {
                try {
                    current.close();
                } catch (IOException error) {
                    Log.w(TAG, "could not close the tunnel", error);
                }
            }
        }
        ThreadPoolExecutor currentWorkers = workers;
        if (currentWorkers != null) {
            currentWorkers.shutdownNow();
            workers = null;
        }
        reader = null;
        unregisterNetworkCallback();
        unregisterPreferenceListener();
        upstreams = Collections.emptyList();
        notifyStateChanged();
    }

    private void startReader() {
        if (reader != null && reader.isAlive()) {
            return;
        }
        ParcelFileDescriptor device = tunnel;
        if (device == null) {
            return;
        }
        reader = new Thread(new Runnable() {
            @Override
            public void run() {
                readLoop(device);
            }
        }, "dns-guard-reader");
        reader.start();
    }

    private void startWorkers() {
        workers = new ThreadPoolExecutor(
                WORKER_COUNT,
                WORKER_COUNT,
                0,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(WORKER_QUEUE_CAPACITY),
                new ThreadPoolExecutor.AbortPolicy());
    }

    private void readLoop(ParcelFileDescriptor device) {
        byte[] buffer = new byte[BUFFER_SIZE];
        while (active && device == tunnel) {
            int length;
            try {
                length = Os.read(device.getFileDescriptor(), buffer, 0, buffer.length);
            } catch (ErrnoException error) {
                if (error.errno == OsConstants.EAGAIN || error.errno == OsConstants.EINTR) {
                    pause();
                    continue;
                }
                Log.w(TAG, "tunnel read failed", error);
                break;
            } catch (InterruptedIOException error) {
                continue;
            }
            if (length <= 0) {
                pause();
                continue;
            }
            try {
                handlePacket(buffer, length);
            } catch (RuntimeException error) {
                Log.w(TAG, "dropping a packet after an unexpected error", error);
            }
        }
        if (device == tunnel) {
            stopGuard();
            stopSelf();
        }
    }

    private static void pause() {
        try {
            Thread.sleep(IDLE_PAUSE_MS);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
        }
    }

    private void handlePacket(byte[] packet, int length) {
        if (length < IPV4_HEADER_LENGTH + UDP_HEADER_LENGTH || (packet[0] & 0xF0) != 0x40) {
            return;
        }
        int headerLength = (packet[0] & 0x0F) * 4;
        if (headerLength < IPV4_HEADER_LENGTH || length < headerLength + UDP_HEADER_LENGTH) {
            return;
        }
        if ((packet[9] & 0xFF) != OsConstants.IPPROTO_UDP) {
            return;
        }
        int sourcePort = readUnsignedShort(packet, headerLength);
        int destinationPort = readUnsignedShort(packet, headerLength + 2);
        int payloadOffset = headerLength + UDP_HEADER_LENGTH;
        if (destinationPort != DNS_PORT || length - payloadOffset < DNS_HEADER_LENGTH) {
            return;
        }
        ReplyTarget target = new ReplyTarget(
                Arrays.copyOfRange(packet, 16, 20),
                Arrays.copyOfRange(packet, 12, 16),
                sourcePort);
        Question question = parseQuestion(packet, payloadOffset, length);
        if (question != null && BLOCKED_LOOKUP.contains(question.name)) {
            byte[] reply = localReply(packet, payloadOffset, question);
            if (reply != null) {
                sendToClient(target, reply);
                return;
            }
        }
        dispatch(new ForwardTask(target, Arrays.copyOfRange(packet, payloadOffset, length)));
    }

    // Answers a guarded name from the guard itself; a null result means the query is forwarded like any other.
    private byte[] localReply(byte[] query, int offset, Question question) {
        Settings settings = readSettings(this);
        if (MODE_ALLOW.equals(settings.mode)) {
            return null;
        }
        if (MODE_REDIRECT.equals(settings.mode)) {
            return redirectResponse(query, offset, question, settings.target);
        }
        return emptyResponse(query, offset, question, NXDOMAIN_RCODE);
    }

    // A guarded name only has the target address in redirect mode, so a query for any other record type gets no records back.
    private static byte[] redirectResponse(byte[] query, int offset, Question question,
            Inet4Address target) {
        byte[] response = emptyResponse(query, offset, question, NOERROR_RCODE);
        if (question.type != DNS_TYPE_A) {
            return response;
        }
        byte[] address = target.getAddress();
        byte[] answer = new byte[16];
        writeUnsignedShort(answer, 0, DNS_NAME_POINTER);
        writeUnsignedShort(answer, 2, DNS_TYPE_A);
        writeUnsignedShort(answer, 4, DNS_CLASS_IN);
        writeInt(answer, 6, REDIRECT_TTL_SECONDS);
        writeUnsignedShort(answer, 10, address.length);
        System.arraycopy(address, 0, answer, 12, address.length);
        writeUnsignedShort(response, 6, 1);
        byte[] combined = new byte[response.length + answer.length];
        System.arraycopy(response, 0, combined, 0, response.length);
        System.arraycopy(answer, 0, combined, response.length, answer.length);
        return combined;
    }

    private void dispatch(Runnable task) {
        ThreadPoolExecutor currentWorkers = workers;
        if (currentWorkers == null) {
            return;
        }
        try {
            currentWorkers.execute(task);
        } catch (RejectedExecutionException error) {
            Log.d(TAG, "dropping a query because the workers are busy", error);
        }
    }

    private void sendToClient(ReplyTarget target, byte[] payload) {
        ParcelFileDescriptor current = tunnel;
        if (current == null) {
            return;
        }
        byte[] packet = udpPacket(
                target.sourceAddress, DNS_PORT, target.clientAddress, target.clientPort, payload);
        try {
            Os.write(current.getFileDescriptor(), packet, 0, packet.length);
        } catch (ErrnoException error) {
            Log.d(TAG, "could not answer a DNS query", error);
        } catch (InterruptedIOException error) {
            Log.d(TAG, "could not answer a DNS query", error);
        }
    }

    private byte[] forward(byte[] query) {
        for (InetAddress server : upstreams) {
            byte[] reply = ask(server, query);
            if (reply != null) {
                return reply;
            }
        }
        return null;
    }

    private byte[] ask(InetAddress server, byte[] query) {
        DatagramSocket socket = null;
        try {
            socket = openUpstreamSocket(server);
            socket.setSoTimeout(UPSTREAM_TIMEOUT_MS);
            socket.send(new DatagramPacket(query, query.length, server, DNS_PORT));
            byte[] buffer = new byte[BUFFER_SIZE];
            DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
            socket.receive(reply);
            if (reply.getLength() <= 0) {
                return null;
            }
            return Arrays.copyOf(reply.getData(), reply.getLength());
        } catch (IOException error) {
            Log.d(TAG, "no answer from " + server.getHostAddress(), error);
            return null;
        } catch (RuntimeException error) {
            Log.w(TAG, "cannot query " + server.getHostAddress(), error);
            return null;
        } finally {
            if (socket != null) {
                socket.close();
            }
        }
    }

    private DatagramSocket openUpstreamSocket(InetAddress server) throws IOException {
        DatagramSocket socket = server instanceof Inet6Address
                ? new DatagramSocket(0, InetAddress.getByName("::"))
                : new DatagramSocket(0);
        if (!protect(socket)) {
            socket.close();
            throw new IOException("could not protect the socket for " + server.getHostAddress());
        }
        return socket;
    }

    private void registerNetworkCallback() {
        if (connectivity == null) {
            connectivity = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        }
        if (connectivity == null || networkCallback != null) {
            return;
        }
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                refreshUpstreams();
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
                refreshUpstreams();
            }

            @Override
            public void onLost(Network network) {
                refreshUpstreams();
            }
        };
        try {
            connectivity.registerDefaultNetworkCallback(networkCallback);
        } catch (RuntimeException error) {
            Log.w(TAG, "could not watch the network for DNS changes", error);
            networkCallback = null;
        }
    }

    private void unregisterNetworkCallback() {
        if (connectivity == null || networkCallback == null) {
            return;
        }
        try {
            connectivity.unregisterNetworkCallback(networkCallback);
        } catch (RuntimeException error) {
            Log.w(TAG, "could not stop watching the network for DNS changes", error);
        }
        networkCallback = null;
    }

    private void refreshUpstreams() {
        List<InetAddress> servers = readNetworkDnsServers(this);
        upstreams = servers.isEmpty() ? FALLBACK_UPSTREAMS : servers;
        notifyStateChanged();
    }

    // Reads the DNS servers of the real networks only; the tunnel's own server is skipped so a lookup can never loop back into the tunnel.
    private static List<InetAddress> readNetworkDnsServers(Context context) {
        List<InetAddress> result = new ArrayList<>();
        Set<InetAddress> seen = new HashSet<>();
        List<InetAddress> secondary = new ArrayList<>();
        try {
            ConnectivityManager manager =
                    (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (manager == null) {
                return result;
            }
            for (Network network : manager.getAllNetworks()) {
                NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
                if (capabilities == null || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue;
                }
                LinkProperties properties = manager.getLinkProperties(network);
                if (properties == null) {
                    continue;
                }
                for (InetAddress address : properties.getDnsServers()) {
                    if (isTunnelAddress(address) || !seen.add(address)) {
                        continue;
                    }
                    if (address instanceof Inet4Address) {
                        result.add(address);
                    } else if (address instanceof Inet6Address) {
                        secondary.add(address);
                    }
                }
            }
            result.addAll(secondary);
        } catch (RuntimeException error) {
            Log.w(TAG, "could not read the network DNS servers", error);
            result.clear();
        }
        return result;
    }

    private static boolean isTunnelAddress(InetAddress address) {
        String host = address.getHostAddress();
        return host.equals(TUNNEL_ADDRESS) || host.equals(DNS_SERVER_ADDRESS)
                || host.equals(TUNNEL_ADDRESS_V6);
    }

    private static List<String> addresses(List<InetAddress> servers) {
        List<String> result = new ArrayList<>(servers.size());
        for (InetAddress server : servers) {
            result.add(server.getHostAddress());
        }
        return result;
    }

    private static List<InetAddress> parseAddresses(String... literals) {
        List<InetAddress> result = new ArrayList<>(literals.length);
        for (String literal : literals) {
            try {
                result.add(InetAddress.getByName(literal));
            } catch (UnknownHostException error) {
                Log.w(TAG, "cannot use the DNS server " + literal, error);
            }
        }
        return Collections.unmodifiableList(result);
    }

    private static void notifyStateChanged() {
        Listener current = listener;
        if (current == null) {
            return;
        }
        try {
            current.onGuardStateChanged();
        } catch (RuntimeException error) {
            Log.w(TAG, "the state listener failed", error);
        }
    }

    private Notification buildNotification() {
        createChannel();
        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("OpenPortal DNS guard")
                .setContentText(notificationText())
                .setOngoing(true)
                .build();
    }

    private void createChannel() {
        NotificationManager manager =
                (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.createNotificationChannel(new NotificationChannel(
                    CHANNEL_ID, "DNS guard", NotificationManager.IMPORTANCE_LOW));
        }
    }

    private String notificationText() {
        Settings settings = readSettings(this);
        if (MODE_ALLOW.equals(settings.mode)) {
            return "Forwarding Meta update hostnames";
        }
        if (MODE_REDIRECT.equals(settings.mode)) {
            return "Redirecting Meta update hostnames to " + settings.target.getHostAddress();
        }
        return "Blocking Meta update hostnames";
    }

    private void refreshNotification() {
        if (!active) {
            return;
        }
        NotificationManager manager =
                (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.notify(NOTIFICATION_ID, buildNotification());
        }
    }

    private void registerPreferenceListener() {
        if (preferences == null) {
            preferences = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        }
        if (preferenceListener != null) {
            return;
        }
        preferenceListener = new SharedPreferences.OnSharedPreferenceChangeListener() {
            @Override
            public void onSharedPreferenceChanged(SharedPreferences values, String key) {
                refreshNotification();
                notifyStateChanged();
            }
        };
        preferences.registerOnSharedPreferenceChangeListener(preferenceListener);
    }

    private void unregisterPreferenceListener() {
        if (preferences == null || preferenceListener == null) {
            return;
        }
        preferences.unregisterOnSharedPreferenceChangeListener(preferenceListener);
        preferenceListener = null;
    }

    private static Question parseQuestion(byte[] packet, int offset, int length) {
        if (length - offset < DNS_HEADER_LENGTH) {
            return null;
        }
        int flags = readUnsignedShort(packet, offset + 2);
        if ((flags & DNS_FLAG_RESPONSE) != 0 || (flags & DNS_FLAG_OPCODE) != 0) {
            return null;
        }
        if (readUnsignedShort(packet, offset + 4) != 1) {
            return null;
        }
        StringBuilder name = new StringBuilder();
        int position = offset + DNS_HEADER_LENGTH;
        while (true) {
            if (position >= length) {
                return null;
            }
            int labelLength = packet[position] & 0xFF;
            position++;
            if (labelLength == 0) {
                break;
            }
            if (labelLength > 63 || position + labelLength > length) {
                return null;
            }
            if (name.length() > 0) {
                name.append('.');
            }
            for (int index = 0; index < labelLength; index++) {
                int value = packet[position + index] & 0xFF;
                name.append((char) (value >= 'A' && value <= 'Z' ? value + 32 : value));
            }
            position += labelLength;
            if (name.length() > MAX_NAME_LENGTH) {
                return null;
            }
        }
        if (name.length() == 0 || position + 4 > length) {
            return null;
        }
        return new Question(name.toString(), readUnsignedShort(packet, position), position + 4);
    }

    private static byte[] emptyResponse(byte[] query, int offset, Question question, int rcode) {
        byte[] response = Arrays.copyOfRange(query, offset, question.end);
        int requestFlags = readUnsignedShort(response, 2);
        int flags = DNS_FLAG_RESPONSE
                | (requestFlags & DNS_FLAG_OPCODE)
                | (requestFlags & DNS_FLAG_RECURSION_DESIRED)
                | DNS_FLAG_RECURSION_AVAILABLE
                | rcode;
        response[2] = (byte) (flags >> 8);
        response[3] = (byte) flags;
        for (int index = 6; index < DNS_HEADER_LENGTH; index++) {
            response[index] = 0;
        }
        return response;
    }

    private static byte[] udpPacket(byte[] sourceAddress, int sourcePort,
            byte[] destinationAddress, int destinationPort, byte[] payload) {
        int totalLength = IPV4_HEADER_LENGTH + UDP_HEADER_LENGTH + payload.length;
        byte[] packet = new byte[totalLength];
        packet[0] = 0x45;
        packet[2] = (byte) (totalLength >> 8);
        packet[3] = (byte) totalLength;
        packet[6] = 0x40;
        packet[8] = 64;
        packet[9] = (byte) OsConstants.IPPROTO_UDP;
        System.arraycopy(sourceAddress, 0, packet, 12, 4);
        System.arraycopy(destinationAddress, 0, packet, 16, 4);
        writeUnsignedShort(packet, 10, checksum(packet, 0, IPV4_HEADER_LENGTH));
        writeUnsignedShort(packet, IPV4_HEADER_LENGTH, sourcePort);
        writeUnsignedShort(packet, IPV4_HEADER_LENGTH + 2, destinationPort);
        writeUnsignedShort(packet, IPV4_HEADER_LENGTH + 4, UDP_HEADER_LENGTH + payload.length);
        System.arraycopy(payload, 0, packet, IPV4_HEADER_LENGTH + UDP_HEADER_LENGTH, payload.length);
        writeUnsignedShort(packet, IPV4_HEADER_LENGTH + 6, udpChecksum(
                sourceAddress, destinationAddress, packet, IPV4_HEADER_LENGTH,
                UDP_HEADER_LENGTH + payload.length));
        return packet;
    }

    private static int udpChecksum(byte[] sourceAddress, byte[] destinationAddress,
            byte[] datagram, int offset, int length) {
        byte[] pseudoHeader = new byte[12];
        System.arraycopy(sourceAddress, 0, pseudoHeader, 0, 4);
        System.arraycopy(destinationAddress, 0, pseudoHeader, 4, 4);
        pseudoHeader[9] = (byte) OsConstants.IPPROTO_UDP;
        writeUnsignedShort(pseudoHeader, 10, length);
        long sum = partialSum(0, pseudoHeader, 0, pseudoHeader.length);
        return finishSum(partialSum(sum, datagram, offset, length));
    }

    private static int checksum(byte[] data, int offset, int length) {
        return finishSum(partialSum(0, data, offset, length));
    }

    private static long partialSum(long sum, byte[] data, int offset, int length) {
        int index = offset;
        int remaining = length;
        while (remaining > 1) {
            sum += ((data[index] & 0xFF) << 8) | (data[index + 1] & 0xFF);
            index += 2;
            remaining -= 2;
        }
        if (remaining == 1) {
            sum += (data[index] & 0xFF) << 8;
        }
        return sum;
    }

    // A folded result of zero is sent as 0xFFFF because a zero UDP checksum means the sender skipped it.
    private static int finishSum(long sum) {
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        int result = (int) (~sum & 0xFFFF);
        return result == 0 ? 0xFFFF : result;
    }

    private static int readUnsignedShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static void writeUnsignedShort(byte[] data, int offset, int value) {
        data[offset] = (byte) (value >> 8);
        data[offset + 1] = (byte) value;
    }

    private static void writeInt(byte[] data, int offset, int value) {
        data[offset] = (byte) (value >> 24);
        data[offset + 1] = (byte) (value >> 16);
        data[offset + 2] = (byte) (value >> 8);
        data[offset + 3] = (byte) value;
    }

    private static final class Question {
        final String name;
        final int type;
        final int end;

        Question(String name, int type, int end) {
            this.name = name;
            this.type = type;
            this.end = end;
        }
    }

    static final class Settings {
        final String mode;
        final Inet4Address target;

        Settings(String mode, Inet4Address target) {
            this.mode = mode;
            this.target = target;
        }
    }

    private static final class ReplyTarget {
        final byte[] sourceAddress;
        final byte[] clientAddress;
        final int clientPort;

        ReplyTarget(byte[] sourceAddress, byte[] clientAddress, int clientPort) {
            this.sourceAddress = sourceAddress;
            this.clientAddress = clientAddress;
            this.clientPort = clientPort;
        }
    }

    private final class ForwardTask implements Runnable {
        private final ReplyTarget target;
        private final byte[] query;

        ForwardTask(ReplyTarget target, byte[] query) {
            this.target = target;
            this.query = query;
        }

        @Override
        public void run() {
            byte[] reply = forward(query);
            if (reply != null) {
                sendToClient(target, reply);
            }
        }
    }
}
