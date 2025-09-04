// main.cpp ────────────────────────────────────────────────────────────────────
#include "umem.hpp"
#include "xsk_socket.hpp"

#include <netinet/ether.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <netinet/in.h> 
#include <arpa/inet.h>

#include <bpf/bpf.h>          
#include <poll.h>
#include <sys/resource.h>     
#include <unistd.h>
#include <vector>
#include <span>
#include <cstdio>
#include <cstdlib>
#include <getopt.h>
#include <string>
#include <sys/ioctl.h>
#include <net/if.h>

#include <unordered_map>

inline uint32_t _32_flip_endian(uint32_t __num) {
    return (
        ((__num >> 24)   & 0x000000FF   )   |
        ((__num >> 8)    & 0x0000FF00   )   |
        ((__num << 8)    & 0x00FF0000   )   |
        ((__num << 24)   & 0xFF000000   )
    );
}

inline uint32_t _16_flip_endian(uint16_t __num) {
    return (
        ((__num >> 8) & 0x00FF  )   |
        ((__num << 8) & 0xFF00  )
    );
}

struct hash {
    size_t m_num_server;
    uint64_t decide_server(const std::pair<uint32_t, uint16_t>& p) {
        return (((static_cast<uint64_t>(std::get<0>(p)) << 16 ) | (std::get<1>(p))) % m_num_server);
    };
};

struct pseudo_header {
    uint32_t src_addr;
    uint32_t dst_addr;
    uint8_t zero;
    uint8_t protocol;
    uint16_t udp_length;
} __attribute__((packed));

uint16_t checksum(const void* data, int len) {
    const uint16_t* buf = (const uint16_t*)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *buf++;
        len -= 2;
    }

    if (len == 1) {
        sum += *(const uint8_t*)buf << 8;
    }

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t)(~sum);
}

uint16_t udp_checksum(const struct iphdr* ip, const struct udphdr* udp, const uint8_t* payload, size_t payload_len) {
    size_t udp_len = sizeof(struct udphdr) + payload_len;
    size_t total_len = sizeof(pseudo_header) + udp_len;

    std::vector<uint8_t> buf(total_len);

    pseudo_header psh;
    psh.src_addr = ip->saddr;
    psh.dst_addr = ip->daddr;
    psh.zero = 0;
    psh.protocol = IPPROTO_UDP;
    psh.udp_length = htons(udp_len);

    memcpy(buf.data(), &psh, sizeof(psh));

    memcpy(buf.data() + sizeof(psh), udp, sizeof(struct udphdr));

    memcpy(buf.data() + sizeof(psh) + sizeof(struct udphdr), payload, payload_len);

    return checksum(buf.data(), total_len);
}

uint16_t ip_checksum(const void* vdata, size_t length) {
    const uint16_t* data = reinterpret_cast<const uint16_t*>(vdata);
    uint32_t acc = 0;

    for (size_t i = 0; i < length / 2; ++i)
        acc += ntohs(data[i]);

    if (length & 1)
        acc += ((const uint8_t*)vdata)[length - 1] << 8;

    while (acc >> 16)
        acc = (acc & 0xFFFF) + (acc >> 16);

    return htons(~acc);
}

static void get_iface_mac(const char* ifname, uint8_t out[6]) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ-1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0) {
        memcpy(out, ifr.ifr_hwaddr.sa_data, 6);
    }
    close(fd);
}

static void 
raise_memlock()
{
    rlimit r{RLIM_INFINITY, RLIM_INFINITY};
    if (setrlimit(RLIMIT_MEMLOCK, &r))
        perror("setrlimit");
}

static void 
attach_xsk_to_map(int map_fd, int xsk_fd, uint32_t qid)
{
    if (bpf_map_update_elem(map_fd, &qid, &xsk_fd, 0) < 0)
    {
        perror("bpf_map_update_elem");
        std::exit(EXIT_FAILURE);
    }
}

int 
main(int argc, char *argv[])
{
    spdlog::set_level(spdlog::level::debug);
    int opt;
    uint32_t num_queues = 0;
    std::string ifname;

    std::vector<uint32_t> num_queues_vec;
    std::vector<std::string> ifnames;
    std::vector<std::tuple<std::string, uint16_t, std::string>> servers; 

    while((opt = getopt(argc, argv, "n:i:s:")) != -1)
    {
        switch(opt) {
            case 'n':
                num_queues_vec.push_back(static_cast<uint32_t>(std::strtoul(optarg, nullptr, 10)));
                num_queues += num_queues_vec.back();
                spdlog::debug("added to num_queue: {0}", num_queues_vec.back());
                break;
            case 'i':
                ifnames.push_back(optarg);
                spdlog::debug("added to ifname: {0}", ifnames.back());
                break;
            case 's':
                std::string s = static_cast<std::string>(optarg);
                size_t colon_pos = s.find(':');
                size_t comma_pos = s.find(",");
                spdlog::debug("colon pos {} comma pos {}", colon_pos, comma_pos);
                servers.push_back({
                    /*ip*/  s.substr(0, colon_pos), 
                    /*port*/ static_cast<uint16_t>(std::stoul(s.substr(colon_pos + 1, comma_pos - colon_pos - 1))), 
                    /*mac*/  s.substr(comma_pos + 1)
                });
                spdlog::debug("added to servers: {0} - {1} - {2}", std::get<0>(servers.back()), std::get<1>(servers.back()), std::get<2>(servers.back()));
                break;
        }
    }

    hash h = hash{};
    h.m_num_server = servers.size();
    spdlog::debug("NUM SERVERS: {}", servers.size());
    raise_memlock();

    XSKSocket::Config xsk_cfg;
    xsk_cfg.rx_size     = 2048;
    xsk_cfg.tx_size     = 2048;
    xsk_cfg.batch_size  = 64;
    xsk_cfg.zero_copy   = true;
    xsk_cfg.need_wakeup = true;

    std::map<std::string, std::unique_ptr<Umem>> umems;
    std::vector<std::unique_ptr<XSKSocket>> ingress_sockets;
    std::vector<struct pollfd>              pollfds;

    try 
    {
        for (size_t i = 0; i < ifnames.size(); i++) {
            Umem::Config umem_cfg;  
            umem_cfg.frame_count = (xsk_cfg.rx_size * num_queues_vec[i]) + umem_cfg.fr_size + xsk_cfg.tx_size;
            umem_cfg.frame_size  = 2048;   
            umem_cfg.fr_size     = 8192;   
            umem_cfg.cr_size     = 8192;   

            spdlog::debug("Configuring UMEM with {} frames, {} bytes/frame.", umem_cfg.frame_count, umem_cfg.frame_size);
            auto new_umem = std::make_unique<Umem>(umem_cfg);
            umems[ifnames[i]] = std::move(new_umem);
            spdlog::debug("UMEM created successfully for iface {}.", ifnames[i]);
            
            std::string path = "/sys/fs/bpf/maps/xdp/redirect/" + ifnames[i] + "/xsks";
            int xsks_map_fd = bpf_obj_get(path.c_str()); 
            if (xsks_map_fd < 0) {
                perror("bpf_obj_get(xsks_map)");
                return EXIT_FAILURE;
            }
            spdlog::debug("BPF XSKMAP FD obtained: {}", xsks_map_fd);
            for (uint32_t qid = 0; qid < num_queues_vec[i]; ++qid) {
                // spdlog::debug("i {} qid {}", ifnames[i], qid);
                auto new_socket = std::make_unique<XSKSocket>(ifnames[i], qid, *umems[ifnames[i]], xsk_cfg);
                ingress_sockets.push_back(std::move(new_socket));
                pollfds.push_back({.fd = ingress_sockets.back()->fd(), .events = POLLIN});
                attach_xsk_to_map(xsks_map_fd, ingress_sockets.back()->fd(), qid);
                spdlog::info("AF_XDP socket for interface {0} queue {1} attached to BPF map.", ifnames[i], qid);
            }
        }
        spdlog::info("All {} AF_XDP ingress_sockets initialized and attached.", ingress_sockets.size());

        std::vector<uint64_t> addrs(xsk_cfg.batch_size);
        std::vector<uint32_t> lens (xsk_cfg.batch_size);

         while (true) {
            int ret = poll(pollfds.data(), pollfds.size(), 100); 

            if (ret < 0) {
                if (errno == EINTR) continue; 
                spdlog::error("Poll error: {}", strerror(errno));
                break;
            }

            if (ret == 0) {
                continue; 
            }

            for (size_t i = 0; i < ingress_sockets.size(); ++i) {
                if (pollfds[i].revents & POLLIN) {
                    XSKSocket* current_socket = ingress_sockets[i].get();

                    uint32_t n_pkts = current_socket->recv(addrs, lens);

                    if (!n_pkts) {
                        continue;
                    }

                    spdlog::debug("Received {} packets on interface {} queue {}", n_pkts, current_socket->ifname(), current_socket->queueId());
                    for (uint32_t j = 0; j < n_pkts; ++j) {
                        const uint8_t* pkt = (*umems[current_socket->ifname()]).getDataPtrOfFrame(addrs[j]);
                        uint32_t       len = lens[j];

                        if (len < sizeof(ethhdr)) {
                            spdlog::warn("Packet on Q{} too short ({}) for Ethernet header.", current_socket->queueId(), len);
                            continue;
                        }

                        ethhdr* eth = (ethhdr*) pkt;
                        iphdr* ip = (iphdr*) (pkt + sizeof(ethhdr)); 
                        udphdr* udph = (udphdr*) (pkt + sizeof(ethhdr) + sizeof(iphdr));

                        spdlog::debug("IP protocol: {0}", static_cast<int>(ip->protocol));
                        spdlog::debug("Destination {0}:{1}", inet_ntoa((in_addr)ip->daddr), ntohs(udph->dest));
                        spdlog::debug("ether dest before: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                eth->h_dest[0], eth->h_dest[1], eth->h_dest[2],
                                eth->h_dest[3], eth->h_dest[4], eth->h_dest[5]);
                        spdlog::debug("ether src before: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                eth->h_source[0], eth->h_source[1], eth->h_source[2],
                                eth->h_source[3], eth->h_source[4], eth->h_source[5]);

                        auto server = servers[h.decide_server(std::make_pair(ip->saddr, udph->source))];

                        udph->dest = _16_flip_endian(std::get<1>(server));
                        ip->daddr = inet_addr(std::get<0>(server).c_str());
                        udph->check = 0;
                        udph->check = udp_checksum(ip, udph, (uint8_t*)udph + sizeof(udphdr), ntohs(udph->len) - sizeof(udphdr));
                        ip->check = 0;
                        ip->check = ip_checksum(ip, ip->ihl * 4);
                        memcpy(eth->h_dest, ether_aton(std::get<2>(server).c_str())->ether_addr_octet, ETH_ALEN);
                        uint8_t if_mac[6];
                        get_iface_mac(current_socket->ifname().c_str(), if_mac);
                        memcpy(eth->h_source, if_mac, ETH_ALEN);

                        spdlog::debug("After changes");
                        spdlog::debug("Destination {0}:{1}", inet_ntoa((in_addr)ip->daddr), ntohs(udph->dest));
                        spdlog::debug("ether dest after: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                eth->h_dest[0], eth->h_dest[1], eth->h_dest[2],
                                eth->h_dest[3], eth->h_dest[4], eth->h_dest[5]);
                        spdlog::debug("ether src after: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                eth->h_source[0], eth->h_source[1], eth->h_source[2],
                                eth->h_source[3], eth->h_source[4], eth->h_source[5]); 
                    }

                    current_socket->send(addrs, lens);
                    current_socket->reapCompletions();
                    current_socket->release(n_pkts);
                    current_socket->refillFillRing();
                }
            }
        }
    }
    catch (const std::exception& e) {
        spdlog::critical("Fatal error: {}", e.what());
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
