#include <errno.h>
#include <signal.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <net/if.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "containers.h"
#include "packet.h"

using namespace std::chrono;
using Clock = std::chrono::system_clock;

//Timestamp helper
static std::string now_str() {
    auto now = Clock::now();
    auto itt = Clock::to_time_t(now);
    std::tm tm;
    localtime_r(&itt, &tm);
    char buf[64];
    strftime(buf, sizeof(buf), "%F %T", &tm);
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    char out[80];
    snprintf(out, sizeof(out), "%s.%03lld", buf, (long long)ms.count());
    return std::string(out);
}

// Global state, queues and configuration

std::atomic<uint64_t> global_packet_id{0};

 // newly captured frames awaiting dissection
Queue<PacketPtr> capturedQueue;
 // frames ready for filtering
Queue<PacketPtr> dissectedQueue;
    // filtered frames to be replayed
Queue<PacketPtr> replayQueue;
    // frames that failed replay and are retained for retries
Queue<PacketPtr> backupQueue;

std::atomic<bool> stop_all{false};

const size_t MAX_MTU = 1500;
const size_t OVERSIZE_THRESHOLD = 5;
std::atomic<size_t> oversize_count{0};

void dissect_packet(const PacketPtr& p) {
    std::vector<std::string> layers = dissect_layers(*p);
    dissectedQueue.enqueue(p);

    // Log minimal summary for console visibility.
    std::cout << "[" << now_str() << "] Dissected packet ID=" << p->id
              << " src=" << p->src_ip << " dst=" << p->dst_ip
              << " layers=(" << layers.size() << ") " << std::endl;
}

// Raw socket creation and binding helper
int create_raw_socket_bind(const std::string& iface) {
    int sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sockfd < 0) {
        std::cerr << "socket() failed: " << strerror(errno) << std::endl;
        return -1;
    }
    // Resolve interface index using ioctl(SIOCGIFINDEX)
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ-1);
    if (ioctl(sockfd, SIOCGIFINDEX, &ifr) == -1) {
        std::cerr << "ioctl(SIOCGIFINDEX) failed: " << strerror(errno) << std::endl;
        close(sockfd);
        return -1;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (bind(sockfd, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
        std::cerr << "bind() failed: " << strerror(errno) << std::endl;
        close(sockfd);
        return -1;
    }
    return sockfd;
}

// Capture thread
void capture_thread_fn(const std::string& iface) {
    int sockfd = create_raw_socket_bind(iface);
    if (sockfd < 0) {
        std::cerr << "Capture thread exiting due to socket setup failure.\n";
        stop_all = true;
        return;
    }
    std::cout << "Capture thread started on interface: " << iface << std::endl;

    // Wake up regularly, so that a quiet interface does not delay the shutdown
    struct timeval timeout;
    timeout.tv_sec = 0;
    timeout.tv_usec = 200000;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    const size_t BUFSZ = 65536;
    std::vector<uint8_t> buf(BUFSZ);

    while (!stop_all) {
        struct sockaddr_ll from;
        socklen_t fromLen = sizeof(from);
        ssize_t n = recvfrom(sockfd, buf.data(), (size_t)BUFSZ, 0,
                             (struct sockaddr*)&from, &fromLen);
        if (n < 0) {
            // timeout or signal: check stop_all and try again
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            std::cerr << "recvfrom error: " << strerror(errno) << std::endl;
            break;
        }

        // Skip frames sent by this machine. Replayed frames are among them, and
        // capturing those again would replay them forever.
        if (from.sll_pkttype == PACKET_OUTGOING) continue;

        // Allocate packet and copy bytes
        PacketPtr p = std::make_shared<Packet>();
        p->id = ++global_packet_id;
        p->timestamp = now_str();
        p->buffer.assign(buf.begin(), buf.begin() + n);

        // Update oversize counter for frames exceeding MTU
        if (p->size() > MAX_MTU) {
            size_t cur = ++oversize_count;
            std::cout << "[" << now_str() << "] Oversized packet observed (size=" << p->size() << ") count=" << cur << std::endl;
        }

        // Enqueue for dissection stage
        capturedQueue.enqueue(p);
    }

    close(sockfd);
    std::cout << "Capture thread exiting.\n";
}

// Dissection worker thread
void dissection_thread_fn() {
    std::cout << "Dissection thread started.\n";
    while (!stop_all) {
        PacketPtr p;
        if (!capturedQueue.try_dequeue(p)) {
            // No available packet; sleep briefly to reduce CPU usage
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }
        if (!p) continue;

        // If many oversized packets have been observed, we avoid heavy parsing.
        if (p->size() > MAX_MTU && oversize_count.load() > OVERSIZE_THRESHOLD) {
            std::cout << "[" << now_str() << "] Skipping heavy dissection for oversized packet ID=" << p->id << " size=" << p->size() << std::endl;
            dissectedQueue.enqueue(p);
            continue;
        }

        // Perform parsing using the stack-based dissection routine.
        dissect_packet(p);
    }
    std::cout << "Dissection thread exiting.\n";
}

// Filtering configuration structure
struct FilterConfig {
    std::string src_ip;
    std::string dst_ip;
    size_t oversize_allowed_before_skip = OVERSIZE_THRESHOLD;
};

// Filtering worker thread
void filtering_thread_fn(const FilterConfig& cfg, bool replay) {
    std::cout << "Filtering thread started. Filtering: src=" << cfg.src_ip << " dst=" << cfg.dst_ip << "\n";
    while (!stop_all) {
        PacketPtr p;
        if (!dissectedQueue.try_dequeue(p)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }
        if (!p) continue;

        // Skip oversized frames if policy dictates.
        if (p->size() > MAX_MTU && oversize_count.load() > cfg.oversize_allowed_before_skip) {
            std::cout << "[" << now_str() << "] Filtering: skipping oversized packet ID=" << p->id << std::endl;
            continue;
        }

        // Apply IP-based filtering; empty filter fields act as wildcards.
        bool match = true;
        if (!cfg.src_ip.empty() && p->src_ip != cfg.src_ip) match = false;
        if (!cfg.dst_ip.empty() && p->dst_ip != cfg.dst_ip) match = false;

        if (match) {
            if (replay) replayQueue.enqueue(p);
            double delay_ms = double(p->size()) / 1000.0;
            std::cout << "[" << now_str() << "] Filtered packet ID=" << p->id
                      << " src=" << p->src_ip << " dst=" << p->dst_ip
                      << " size=" << p->size() << " estimated_delay_ms=" << std::fixed << std::setprecision(3) << delay_ms
                      << std::endl;
        } 
        else {
            // Not matched: dropping the last reference frees the packet
        }
    }
    std::cout << "Filtering thread exiting.\n";
}

// Create a raw send socket used by replay and backup threads.
int create_raw_send_socket() {
    int sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sockfd < 0) {
        std::cerr << "send socket() failed: " << strerror(errno) << std::endl;
        return -1;
    }
    return sockfd;
}

// Replay worker thread
void replay_thread_fn(const std::string& iface) {
    int send_sock = create_raw_send_socket();
    if (send_sock < 0) {
        std::cerr << "Replay thread cannot create send socket; replay disabled.\n";
        // If socket creation fails, move queued packets to backup for visibility/handling.
        while (!stop_all) {
            PacketPtr p;
            if (replayQueue.try_dequeue(p)) {
                p->replay_attempts++;
                backupQueue.enqueue(p);
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        }
        return;
    }

    // Resolve interface index for the destination sockaddr_ll used by sendto.
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ-1);
    if (ioctl(send_sock, SIOCGIFINDEX, &ifr) == -1) {
        std::cerr << "ioctl(SIOCGIFINDEX) failed in replay: " << strerror(errno) << std::endl;
    }
    struct sockaddr_ll dest;
    memset(&dest, 0, sizeof(dest));
    dest.sll_family = AF_PACKET;
    dest.sll_ifindex = ifr.ifr_ifindex;
    dest.sll_halen = ETH_ALEN;

    std::cout << "Replay thread started (send socket ok).\n";

    while (!stop_all) {
        PacketPtr p;
        if (!replayQueue.try_dequeue(p)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        if (!p) continue;

        // Simulate scheduling delay proportional to frame size.
        int delay_ms = int(p->size() / 1000.0);
        if (delay_ms <= 0) delay_ms = 1;
        std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));

        ssize_t sent = sendto(send_sock, p->buffer.data(), p->buffer.size(), 0,
                              (struct sockaddr*)&dest, sizeof(dest));
        if (sent == (ssize_t)p->buffer.size()) {
            std::cout << "[" << now_str() << "] Replayed packet ID=" << p->id << " size=" << p->size()
                      << " delay_ms=" << delay_ms << std::endl;
        } else {
            p->replay_attempts++;
            std::cerr << "[" << now_str() << "] Replay error for packet ID=" << p->id
                      << " attempt=" << p->replay_attempts << " errno=" << errno << " msg=" << strerror(errno) << std::endl;
            if (p->replay_attempts > 2) {
                std::cerr << "[" << now_str() << "] Moving packet ID=" << p->id << " to backup after retries\n";
                backupQueue.enqueue(p);
            } else {
                // Re-enqueue for another retry attempt.
                replayQueue.enqueue(p);
            }
        }
    }

    close(send_sock);
    std::cout << "Replay thread exiting.\n";
}

// Backup handler thread
void backup_thread_fn(const std::string& iface) {
    std::cout << "Backup thread started.\n";
    int send_sock = create_raw_send_socket();
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ-1);
    if (ioctl(send_sock, SIOCGIFINDEX, &ifr) == -1) {
    
    }
    struct sockaddr_ll dest;
    memset(&dest, 0, sizeof(dest));
    dest.sll_family = AF_PACKET;
    dest.sll_ifindex = ifr.ifr_ifindex;
    dest.sll_halen = ETH_ALEN;

    while (!stop_all) {
        PacketPtr p;
        if (!backupQueue.try_dequeue(p)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        if (!p) continue;

        // Try a final send attempt.
        ssize_t sent = sendto(send_sock, p->buffer.data(), p->buffer.size(), 0,
                              (struct sockaddr*)&dest, sizeof(dest));
        if (sent == (ssize_t)p->buffer.size()) {
            std::cout << "[" << now_str() << "] Backup: successfully replayed packet ID=" << p->id << std::endl;
        } else {
            std::cerr << "[" << now_str() << "] Backup: dropping packet ID=" << p->id
                      << " after " << ++p->replay_attempts << " failed attempts" << std::endl;
        }
    }
    if (send_sock >= 0) close(send_sock);
    std::cout << "Backup thread exiting.\n";
}


void display_replay_queue() {
    auto items = replayQueue.snapshot();
    std::cout << "---- Replay Queue (" << items.size() << ") ----\n";
    for (auto p : items) {
        if (p) {
            double delay = double(p->size()) / 1000.0;
            std::cout << "ID=" << p->id << " size=" << p->size() << " delay_ms=" << delay << " attempts=" << p->replay_attempts << "\n";
        }
    }
}

// Loopback delivers every sent frame back to us as a received one, so replaying
// there could never stop.
bool is_loopback(const std::string& iface) {
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ-1);
    bool loopback = ioctl(sockfd, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_LOOPBACK);
    close(sockfd);
    return loopback;
}

void handle_signal(int) {
    stop_all = true;
}

void print_usage(const char* prog) {
    std::cerr << "Usage: sudo " << prog << " <network_interface> [options]\n"
              << "  --src IP        only keep packets from this address\n"
              << "  --dst IP        only keep packets to this address\n"
              << "  --seconds N     stop after N seconds (default 60, 0 = until Ctrl+C)\n"
              << "  --no-replay     only monitor, never send packets\n"
              << "Packets are only replayed when --src or --dst is given.\n";
}

int main(int argc, char* argv[]) {
    std::string iface;
    FilterConfig cfg;
    long seconds = 60;
    bool replay = true;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        bool hasValue = i + 1 < argc;
        if (arg == "--src" && hasValue) {
            cfg.src_ip = argv[++i];
        } else if (arg == "--dst" && hasValue) {
            cfg.dst_ip = argv[++i];
        } else if (arg == "--seconds" && hasValue) {
            char* end = nullptr;
            seconds = std::strtol(argv[++i], &end, 10);
            if (*end != '\0' || seconds < 0) {
                print_usage(argv[0]);
                return 1;
            }
        } else if (arg == "--no-replay") {
            replay = false;
        } else if (iface.empty() && arg[0] != '-') {
            iface = arg;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }
    if (iface.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    std::cout << "Network Monitor Starting. Interface: " << iface << "\n";
    if (replay && cfg.src_ip.empty() && cfg.dst_ip.empty()) {
        // Without a filter this would send all traffic back onto the network
        std::cout << "Replay is off: give --src or --dst to choose what to replay.\n";
        replay = false;
    } else if (replay && is_loopback(iface)) {
        std::cout << "Replay is off: replaying on a loopback interface would never end.\n";
        replay = false;
    }

    // Starts pipeline threads
    std::vector<std::thread> threads;
    threads.emplace_back(capture_thread_fn, iface);
    threads.emplace_back(dissection_thread_fn);
    threads.emplace_back(filtering_thread_fn, cfg, replay);
    if (replay) {
        threads.emplace_back(replay_thread_fn, iface);
        threads.emplace_back(backup_thread_fn, iface);
    }

    const auto start = std::chrono::steady_clock::now();
    auto lastStatus = start;
    while (!stop_all) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        const auto now = std::chrono::steady_clock::now();
        if (seconds > 0 && now - start >= std::chrono::seconds(seconds)) break;
        if (now - lastStatus >= std::chrono::seconds(5)) {
            lastStatus = now;
            std::cout << "----- Status snapshot at " << now_str() << " -----\n";
            display_replay_queue();
        }
    }

    std::cout << "Stopping threads...\n";
    stop_all = true;
    for (auto& t : threads) t.join();

    std::cout << "All threads stopped. Captured " << global_packet_id << " packets. Exiting.\n";
    return 0;
}
