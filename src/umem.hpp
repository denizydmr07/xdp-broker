#pragma once

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <vector>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/xsk.h>
#include "spdlog/spdlog.h"

struct xsk_umem_info {
	struct xsk_ring_prod fq;
	struct xsk_ring_cons cq;
	struct xsk_umem *umem;
};


class Umem
{
public:
    struct Config {
        uint16_t frame_count = 8192;
        uint16_t frame_size  = 2048;
        uint32_t fr_size     = XSK_RING_PROD__DEFAULT_NUM_DESCS * 2;
        uint32_t cr_size     = XSK_RING_PROD__DEFAULT_NUM_DESCS;
    };

    Umem(Config&);

    ~Umem();

    Umem(const Umem &) = delete;
    Umem &operator=(const Umem &) = delete;
    Umem(Umem &&) = delete;
    Umem &operator=(Umem &&) = delete;

    [[nodiscard]] inline uint16_t   getFrameSize()          const { return m_frame_size; }
    [[nodiscard]] inline uint16_t   getFrameCount()         const { return m_frame_count; }
    [[nodiscard]] inline size_t     getFreeFrameCount()     { return m_free_frames.size(); }

    [[nodiscard]] inline void *getInfo() { return m_umem_info; }
    [[nodiscard]] inline Config* getConfig() {return &m_cfg;}

    std::pair<bool, std::vector<uint64_t>>
    allocateFrames(uint32_t count);

    void freeFrame(uint64_t addr);

    const uint8_t *getDataPtrOfFrame(uint64_t addr) const;

    void setDataOfFrame(uint64_t addr,
                        const uint8_t *data,
                        size_t data_len);

private:
    void *m_umem_info = nullptr;
    void *m_buffer = nullptr;
    uint16_t m_frame_size = 0;
    uint16_t m_frame_count = 0;
    Config m_cfg;

    std::vector<uint64_t> m_free_frames;

    bool addrValid(uint64_t addr) const
    {
        return addr % m_frame_size == 0 &&
               addr < static_cast<uint64_t>(m_frame_count) * m_frame_size;
    }
};

inline Umem::Umem(Config& cfg)
    : m_frame_size(cfg.frame_size),
      m_frame_count(cfg.frame_count),
      m_cfg(cfg)
{
    const size_t buf_size = static_cast<size_t>(cfg.frame_count) * cfg.frame_size;

    if (posix_memalign(&m_buffer, getpagesize(), buf_size))
        throw std::runtime_error("posix_memalign failed for UMEM");

    xsk_umem_config umem_cfg{
        .fill_size = cfg.fr_size,
        .comp_size = cfg.cr_size,
        .frame_size = cfg.frame_size,
        .frame_headroom = XSK_UMEM__DEFAULT_FRAME_HEADROOM,
        .flags = 0};

    auto *umem = new xsk_umem_info;
    std::memset(umem, 0, sizeof(*umem));
    int ret = xsk_umem__create(
                &umem->umem,
                m_buffer,
                buf_size,
                &umem->fq,
                &umem->cq,
                &umem_cfg
    );
    if (ret)
    {
        free(m_buffer);
        delete umem;
        throw std::runtime_error("xsk_umem__create() failed: " + std::to_string(ret));
    }

    m_umem_info = umem;

    m_free_frames.reserve(cfg.frame_count);
    for (uint16_t i = 0; i < cfg.frame_count; ++i)
        m_free_frames.push_back(static_cast<uint64_t>(i) * cfg.frame_size);
}

inline Umem::~Umem()
{
    if (m_umem_info)
    {
        auto *info = static_cast<xsk_umem_info *>(m_umem_info);
        xsk_umem__delete(info->umem);
        delete info;
    }
    free(m_buffer);
}

inline std::pair<bool, std::vector<uint64_t>>
Umem::allocateFrames(uint32_t count)
{
    if (m_free_frames.size() < count)
    {
        spdlog::error("UMEM: requested {} frames, only {} available",
                      count, m_free_frames.size());
        return {false, {}};
    }

    std::vector<uint64_t> out;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i)
    {
        out.push_back(m_free_frames.back());
        m_free_frames.pop_back();
    }
    return {true, std::move(out)};
}

static __always_inline uint64_t frame_base(uint64_t addr,
                                           uint32_t frame_size)
{
    return addr & ~(uint64_t)(frame_size - 1);
}

inline void Umem::freeFrame(uint64_t addr)
{
    addr &= ~(uint64_t)(m_frame_size - 1);         

    if (addr % m_frame_size != 0 ||
        addr >= (uint64_t)m_frame_count * m_frame_size)
    {
        spdlog::warn("UMEM: dropping out-of-range addr {}", addr);
        return;                                    
    }

    m_free_frames.push_back(addr);
}
inline const uint8_t *Umem::getDataPtrOfFrame(uint64_t addr) const
{
    return static_cast<const uint8_t *>(xsk_umem__get_data(m_buffer, addr));
}

inline void Umem::setDataOfFrame(uint64_t addr,
                                 const uint8_t *data,
                                 size_t data_len)
{
    if (data_len > m_frame_size)
        throw std::out_of_range("payload bigger than frame");

    std::memcpy(xsk_umem__get_data(m_buffer, addr), data, data_len);
}