#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "containers.h"

// Packet representation

struct Packet {
    uint64_t id;
    std::string timestamp;
    std::vector<uint8_t> buffer;
    std::string src_ip;
    std::string dst_ip;

    // Tracks how many replay attempts have been made for this packet.
    // Atomic because the status display reads it while a worker changes it.
    std::atomic<int> replay_attempts{0};

    Packet() : id(0), timestamp(""), buffer(), src_ip(), dst_ip() {}
    size_t size() const { return buffer.size(); }
};

// Every stage shares ownership, so a packet stays valid while the status
// display looks at it and is freed when the last stage lets go of it.
using PacketPtr = std::shared_ptr<Packet>;

// IP address formatting helpers

inline std::string ipv4_to_string(const void* addr) {
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, addr, buf, sizeof(buf));
    return std::string(buf);
}
inline std::string ipv6_to_string(const void* addr) {
    char buf[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, addr, buf, sizeof(buf));
    return std::string(buf);
}

//Packet parsing functions (stack-oriented)

//Parse a raw Ethernet header from the buffer at the beginning

inline bool parse_ethernet(const std::vector<uint8_t>& buf, Stack<std::string>& layerStack, size_t& offset, uint16_t& ethertype) {
    if (buf.size() < 14) return false;
    // Ethernet header layout: dst(6) | src(6) | type(2)
    ethertype = (buf[12] << 8) | buf[13];
    std::ostringstream ss;
    ss << "Ethernet: type=0x" << std::hex << ethertype;
    layerStack.push(ss.str());
    offset = 14;
    return true;
}

//Parse an IPv4 header at the current offset, push a description

inline bool parse_ipv4(const std::vector<uint8_t>& buf, Stack<std::string>& layerStack, size_t& offset, uint8_t& protocol, std::string& src, std::string& dst) {
    if (buf.size() < offset + sizeof(struct iphdr)) return false;
    struct iphdr ih;
    std::memcpy(&ih, buf.data() + offset, sizeof(struct iphdr));
    size_t ihl = ih.ihl * 4;
    // A header is at least 20 bytes; a smaller value means a malformed packet
    if (ihl < sizeof(struct iphdr) || buf.size() < offset + ihl) return false;
    struct in_addr saddr, daddr;
    saddr.s_addr = ih.saddr;
    daddr.s_addr = ih.daddr;
    src = ipv4_to_string(&saddr);
    dst = ipv4_to_string(&daddr);
    protocol = ih.protocol;
    std::ostringstream ss;
    ss << "IPv4: src=" << src << " dst=" << dst << " proto=" << (int)protocol;
    layerStack.push(ss.str());
    offset += ihl;
    return true;
}

//Parse an IPv6 header at the current offset, push a description

inline bool parse_ipv6(const std::vector<uint8_t>& buf, Stack<std::string>& layerStack, size_t& offset, uint8_t& next_header, std::string& src, std::string& dst) {
    if (buf.size() < offset + sizeof(struct ip6_hdr)) return false;
    struct ip6_hdr ip6;
    std::memcpy(&ip6, buf.data() + offset, sizeof(struct ip6_hdr));
    next_header = ip6.ip6_nxt;
    src = ipv6_to_string(&ip6.ip6_src);
    dst = ipv6_to_string(&ip6.ip6_dst);
    std::ostringstream ss;
    ss << "IPv6: src=" << src << " dst=" << dst << " nxt=" << (int)next_header;
    layerStack.push(ss.str());
    offset += sizeof(struct ip6_hdr);
    return true;
}

// Parse a TCP header at the current offset and push a description

inline bool parse_tcp(const std::vector<uint8_t>& buf, Stack<std::string>& layerStack, size_t& offset) {
    if (buf.size() < offset + sizeof(struct tcphdr)) return false;
    struct tcphdr th;
    std::memcpy(&th, buf.data() + offset, sizeof(struct tcphdr));
    size_t data_offset = th.th_off * 4;
    if (data_offset < sizeof(struct tcphdr) || buf.size() < offset + data_offset) return false;
    uint16_t srcp = ntohs(th.source);
    uint16_t dstp = ntohs(th.dest);
    std::ostringstream ss;
    ss << "TCP: src_port=" << srcp << " dst_port=" << dstp;
    layerStack.push(ss.str());
    offset += data_offset;
    return true;
}

//Parse a UDP header at the current offset and push a description

inline bool parse_udp(const std::vector<uint8_t>& buf, Stack<std::string>& layerStack, size_t& offset) {
    if (buf.size() < offset + sizeof(struct udphdr)) return false;
    struct udphdr uh;
    std::memcpy(&uh, buf.data() + offset, sizeof(struct udphdr));
    uint16_t srcp = ntohs(uh.source);
    uint16_t dstp = ntohs(uh.dest);
    std::ostringstream ss;
    ss << "UDP: src_port=" << srcp << " dst_port=" << dstp;
    layerStack.push(ss.str());
    offset += sizeof(struct udphdr);
    return true;
}

// Parses the layers of a frame, fills in its IP addresses and returns one line
// per layer, innermost first.
inline std::vector<std::string> dissect_layers(Packet& p) {
    Stack<std::string> layerStack;
    size_t offset = 0;
    uint16_t ethertype = 0;

    if (!parse_ethernet(p.buffer, layerStack, offset, ethertype)) {
        layerStack.push("Ethernet: parse_error");
    } 
    // IPv4
    else {
        if (ethertype == 0x0800) { 
            uint8_t proto = 0;
            std::string src, dst;
            if (!parse_ipv4(p.buffer, layerStack, offset, proto, src, dst)) {
                layerStack.push("IPv4: parse_error");
            } else {
                p.src_ip = src;
                p.dst_ip = dst;
                if (proto == IPPROTO_TCP) {
                    if (!parse_tcp(p.buffer, layerStack, offset)) layerStack.push("TCP: parse_error");
                } else if (proto == IPPROTO_UDP) {
                    if (!parse_udp(p.buffer, layerStack, offset)) layerStack.push("UDP: parse_error");
                } else {
                    std::ostringstream ss; ss << "IPv4: other_proto=" << (int)proto;
                    layerStack.push(ss.str());
                }
            }
        } 
        // IPv6
        else if (ethertype == 0x86DD) {
            uint8_t nxt = 0;
            std::string src, dst;
            if (!parse_ipv6(p.buffer, layerStack, offset, nxt, src, dst)) {
                layerStack.push("IPv6: parse_error");
            } else {
                p.src_ip = src;
                p.dst_ip = dst;
                if (nxt == IPPROTO_TCP) {
                    if (!parse_tcp(p.buffer, layerStack, offset)) layerStack.push("TCP: parse_error");
                } else if (nxt == IPPROTO_UDP) {
                    if (!parse_udp(p.buffer, layerStack, offset)) layerStack.push("UDP: parse_error");
                } else {
                    std::ostringstream ss; ss << "IPv6: other_nxt=" << (int)nxt;
                    layerStack.push(ss.str());
                }
            }
        } else {
            std::ostringstream ss; ss << "Ethernet: unknown_ethertype=0x" << std::hex << ethertype;
            layerStack.push(ss.str());
        }
    }

    return layerStack.snapshot();
}
