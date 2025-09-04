#include "xsk_socket.hpp"

#include <cstring>
#include <unistd.h>
#include <sys/mman.h> 

inline xsk_ring_cons* XSKSocket::cqRing() {
    auto* info = static_cast<xsk_umem_info*>(m_umem->getInfo());
    return &info->cq;
}


inline xsk_ring_prod* XSKSocket::fqRing() {
    auto* info = static_cast<xsk_umem_info*>(m_umem->getInfo());
    return &info->fq;
}

XSKSocket::XSKSocket(
    const std::string&  p_ifname,
    uint32_t            p_queue_id,
    Umem&               p_umem,
    const Config&       cfg
) : m_umem(&p_umem), m_queue_id(p_queue_id), m_cfg(cfg) , m_ifname(p_ifname)
{
    
    xsk_socket_config sk_cfg{};
    sk_cfg.rx_size      = cfg.rx_size;
    sk_cfg.tx_size      = cfg.tx_size;
    sk_cfg.libbpf_flags = XSK_LIBBPF_FLAGS__INHIBIT_PROG_LOAD;
    sk_cfg.xdp_flags    = XDP_FLAGS_DRV_MODE;
    sk_cfg.bind_flags   = XDP_USE_NEED_WAKEUP | XDP_ZEROCOPY;
    int ret = xsk_socket__create(
        &m_xsk,
        p_ifname.c_str(),
        p_queue_id,
        static_cast<xsk_umem_info*>(m_umem->getInfo())->umem,
        &m_rx,
        &m_tx,
        &sk_cfg
    );

    if (ret) {
        if (ret == -EOPNOTSUPP) {
            spdlog::warn("Iface {} does not support zero copy mode, falling back to SKB mode, error code: {}", p_ifname, ret);
            
            sk_cfg.xdp_flags    = XDP_FLAGS_SKB_MODE;
            sk_cfg.bind_flags   = XDP_USE_NEED_WAKEUP;

            ret = xsk_socket__create(
                &m_xsk,
                p_ifname.c_str(),
                p_queue_id,
                static_cast<xsk_umem_info*>(m_umem->getInfo())->umem,
                &m_rx,
                &m_tx,
                &sk_cfg
            );

            

            if (ret) {
                throw std::runtime_error("xsk_socket__create failed: " + std::to_string(ret));
            } else {
                spdlog::info("XSK socket created in SKB mode for iface {}.", p_ifname);
            }
        } else {
            throw std::runtime_error("xsk_socket__create failed: " + std::to_string(ret));
        }
    } else {
        spdlog::info("XSK socket created in zero copy mode for iface {}.", p_ifname);
    }

    
    m_fd = xsk_socket__fd(m_xsk);

    auto frames = m_umem->allocateFrames(cfg.rx_size);
    if (!frames.first) {
        throw std::runtime_error("not enough UMEM frames to fill RX");
    }


    uint32_t idx = 0;
    if (xsk_ring_prod__reserve(fqRing(), frames.second.size(), &idx) != frames.second.size()) {
         throw std::runtime_error("FQ reserve failed (prime)");
    }

    for (size_t i = 0; i < frames.second.size(); ++i)
        *xsk_ring_prod__fill_addr(fqRing(), idx + i) = (frames.second)[i];
       
    xsk_ring_prod__submit(fqRing(), frames.second.size());

    m_tmp_addrs.resize(cfg.batch_size);
}

XSKSocket::~XSKSocket()
{
    xsk_socket__delete(m_xsk);
}

uint32_t
XSKSocket::recv(std::span<uint64_t> addrs,
                std::span<uint32_t> lens)
{
    uint32_t idx;
    uint32_t rcvd = xsk_ring_cons__peek(&m_rx, m_cfg.batch_size, &idx);
    for (uint32_t i = 0; i < rcvd; ++i) {
        const xdp_desc* d = xsk_ring_cons__rx_desc(&m_rx, idx + i);
        addrs[i] = d->addr;
        lens [i] = d->len;
    }
    return rcvd;
}

void 
XSKSocket::release(uint32_t cnt)
{
    if (cnt)
        xsk_ring_cons__release(&m_rx, cnt);
}

void
XSKSocket::send(std::span<const uint64_t> addrs,
                std::span<const uint32_t> lens)
{
    if (addrs.empty()) return;

    uint32_t idx;
    if (xsk_ring_prod__reserve(&m_tx, addrs.size(), &idx) != addrs.size())
        return;                     // TX ring full – drop or retry later

    for (size_t i = 0; i < addrs.size(); ++i) {
        xdp_desc* d = xsk_ring_prod__tx_desc(&m_tx, idx + i);
        d->addr = addrs[i];
        d->len  = lens[i];
    }
    xsk_ring_prod__submit(&m_tx, addrs.size());

    if (xsk_ring_prod__needs_wakeup(&m_tx)) {
        // spdlog::info("HERE");
        int ret = sendto(m_fd, nullptr, 0, MSG_DONTWAIT, nullptr, 0);
        if (ret < 0)
            spdlog::warn("sendto failed: {}", strerror(errno));
    }
}

void
XSKSocket::reapCompletions()
{
    uint32_t idx;
    uint32_t done = xsk_ring_cons__peek(cqRing(), m_cfg.batch_size, &idx);
    if (!done) return;

    m_tmp_addrs.resize(done);
    for (uint32_t i = 0; i < done; ++i)
        m_tmp_addrs[i] = *xsk_ring_cons__comp_addr(cqRing(), idx + i);

    xsk_ring_cons__release(cqRing(), done);

    // recycle frames back to UMEM free-list
    for (uint64_t a : m_tmp_addrs)
        m_umem->freeFrame(a);
}

void 
XSKSocket::refillFillRing(uint32_t watermark)
{
    const uint32_t space = xsk_prod_nb_free(fqRing(), m_umem->getConfig()->fr_size);
    if (space < watermark)
        return;

    uint32_t free_desc = xsk_prod_nb_free(fqRing(),
                                               m_umem->getConfig()->fr_size);

    if (free_desc >= watermark)             
        return;
    if (free_desc >= m_cfg.rx_size)      // ring already full enough
        return;

    uint32_t need = m_cfg.rx_size - space;
    if (!need) return;

    auto frames = m_umem->allocateFrames(need);
    if (!frames.first) return;

    uint32_t idx = 0;
    if (xsk_ring_prod__reserve(fqRing(), frames.second.size(), &idx) != frames.second.size())
        return;

    for (size_t i = 0; i < frames.second.size(); ++i)
        *xsk_ring_prod__fill_addr(fqRing(), idx + i) = (frames.second)[i];

    xsk_ring_prod__submit(fqRing(), frames.second.size());
}

