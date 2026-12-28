// Tests for the containers and the packet parser. They use hand-made frames,
// so they need neither root nor a network.
#include <iostream>

#include "packet.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            std::cerr << __FILE__ << ":" << __LINE__ << ": " #condition "\n"; \
            ++failures;                                                       \
        }                                                                     \
    } while (0)

using Bytes = std::vector<uint8_t>;

static void append(Bytes& to, const Bytes& more) {
    to.insert(to.end(), more.begin(), more.end());
}

static Bytes ethernet(uint16_t type) {
    Bytes b(12, 0);
    b.push_back(type >> 8);
    b.push_back(type & 0xff);
    return b;
}

// 192.168.1.10 -> 192.168.1.1
static Bytes ipv4(uint8_t protocol, uint8_t firstByte = 0x45) {
    return {firstByte, 0, 0, 40, 0, 0, 0, 0, 64, protocol, 0, 0,
            192, 168, 1, 10, 192, 168, 1, 1};
}

// port 443 -> 51000
static Bytes tcp(uint8_t dataOffset = 0x50) {
    return {0x01, 0xBB, 0xC7, 0x38, 0, 0, 0, 0, 0, 0, 0, 0, dataOffset, 0x10, 0, 0, 0, 0, 0, 0};
}

static std::vector<std::string> dissect(const Bytes& frame, Packet& p) {
    p.buffer = frame;
    return dissect_layers(p);
}

static void testContainers() {
    Queue<int> q;
    int v = 0;
    CHECK(!q.try_dequeue(v));
    q.enqueue(1);
    q.enqueue(2);
    CHECK(q.try_dequeue(v) && v == 1);
    CHECK(q.try_dequeue(v) && v == 2);
    CHECK(q.empty());
    q.enqueue(3);  // usable again after it was emptied
    CHECK(q.peek(v) && v == 3);

    Stack<int> s;
    s.push(1);
    s.push(2);
    CHECK(s.snapshot() == (std::vector<int>{2, 1}));
    CHECK(s.pop() == 2 && s.pop() == 1);
    bool threw = false;
    try { s.pop(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw);
}

static void testIpv4Tcp() {
    Bytes frame = ethernet(0x0800);
    append(frame, ipv4(6));
    append(frame, tcp());
    Packet p;
    auto layers = dissect(frame, p);
    CHECK(p.src_ip == "192.168.1.10");
    CHECK(p.dst_ip == "192.168.1.1");
    CHECK(layers.size() == 3);
    CHECK(layers.front() == "TCP: src_port=443 dst_port=51000");
}

static void testIpv6Udp() {
    Bytes frame = ethernet(0x86DD);
    Bytes header(40, 0);
    header[0] = 0x60;
    header[6] = 17;
    header[23] = 1;  // ::1
    header[39] = 2;  // ::2
    append(frame, header);
    append(frame, {0, 53, 0x30, 0x39, 0, 8, 0, 0});
    Packet p;
    auto layers = dissect(frame, p);
    CHECK(p.src_ip == "::1");
    CHECK(p.dst_ip == "::2");
    CHECK(layers.front() == "UDP: src_port=53 dst_port=12345");
}

static void testMalformed() {
    Packet empty;
    CHECK(dissect({}, empty).front() == "Ethernet: parse_error");

    // An IPv4 header length of 4 bytes is impossible
    Bytes shortHeader = ethernet(0x0800);
    append(shortHeader, ipv4(6, 0x41));
    append(shortHeader, tcp());
    Packet a;
    CHECK(dissect(shortHeader, a).front() == "IPv4: parse_error");
    CHECK(a.src_ip.empty());

    // The TCP header claims 60 bytes, but the frame ends after 20
    Bytes truncated = ethernet(0x0800);
    append(truncated, ipv4(6));
    append(truncated, tcp(0xF0));
    Packet b;
    CHECK(dissect(truncated, b).front() == "TCP: parse_error");

    // No prefix of a valid frame may read past its end (checked by ASan in CI)
    Bytes frame = ethernet(0x0800);
    append(frame, ipv4(6));
    append(frame, tcp());
    for (size_t n = 0; n < frame.size(); ++n) {
        Packet c;
        CHECK(!dissect(Bytes(frame.begin(), frame.begin() + n), c).empty());
    }
}

int main() {
    testContainers();
    testIpv4Tcp();
    testIpv6Udp();
    testMalformed();
    if (failures == 0) std::cout << "All checks passed\n";
    return failures;
}
