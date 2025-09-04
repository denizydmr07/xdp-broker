#pragma once

#include <bpf/xsk.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <poll.h>

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#include <span>

#include "umem.hpp"

class XSKSocket {
    public:
        struct Config {
            uint32_t rx_size    = 2048;
            uint32_t tx_size    = 2048;
            uint16_t batch_size = 64;      
            bool     zero_copy  = true;
            bool     need_wakeup = true;     
        };

        XSKSocket(
            const std::string&  p_ifname,
            uint32_t            p_queue_id,
            Umem&               p_umem,
            const Config&       p_cfg
        );

        ~XSKSocket();

        XSKSocket(const XSKSocket&)                 = delete;
        XSKSocket& operator=(const XSKSocket&)      = delete;

        [[nodiscard]] inline int           fd()         const noexcept { return m_fd; }
        [[nodiscard]] inline uint32_t      queueId()    const noexcept { return m_queue_id; }
        [[nodiscard]] inline uint16_t      batch()      const noexcept { return m_cfg.batch_size; }
        [[nodiscard]] inline std::string   ifname()     const noexcept { return m_ifname; }

        uint32_t recv(std::span<uint64_t> addrs,
                      std::span<uint32_t> lens);
        void     release(uint32_t cnt);

        void     send(std::span<const uint64_t> addrs,
                      std::span<const uint32_t> lens);
        void     reapCompletions();

        void     refillFillRing(uint32_t low_watermark = 128);

    private:
        struct xsk_ring_cons  m_rx{};
        struct xsk_ring_prod  m_tx{};
        struct xsk_socket*    m_xsk{nullptr};

        Umem*       m_umem{};
        int         m_fd{-1};
        uint32_t    m_queue_id{};
        Config      m_cfg{};
        std::string m_ifname;

        std::vector<uint64_t> m_tmp_addrs;

        xsk_ring_cons* cqRing();
        xsk_ring_prod* fqRing();
};