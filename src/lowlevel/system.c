/*
 * system.c -- reconstructed boot/system-control functions from the first
 * 0x400 bytes of the nordbuds3 ROM image.
 *
 * Every function is transcribed from the retained Hex-Rays dump with the
 * original MMIO/state addresses preserved.  The critical-section idiom
 * (BASEPRI = 64, then restore) is kept as an explicit sequence rather than
 * folded into a helper, so each reconstruction stays close to its original.
 */
#include "nb/lowlevel.h"

#ifdef NB_HOST
#include "host_bus.h"
#define NB_READ32(a)        nb_read32((uint32_t)(a))
#define NB_WRITE32(a, v)    nb_write32((uint32_t)(a), (uint32_t)(v))
#define NB_WRITE8(a, v)     nb_write8((uint32_t)(a), (uint8_t)(v))
#define NB_GET_CPSR()       (nb_host_cpsr)
#define NB_SET_BASEPRI(v)   do { nb_host_basepri = (uint32_t)(v); } while (0)
#define NB_LR()             (nb_host_lr)
#else
#define NB_READ32(a)        (*(volatile uint32_t *)(a))
#define NB_WRITE32(a, v)    do { *(volatile uint32_t *)(a) = (uint32_t)(v); } while (0)
#define NB_WRITE8(a, v)     do { *(volatile uint8_t *)(a) = (uint8_t)(v); } while (0)
static inline uint32_t nb_get_cpsr(void)
{
    uint32_t v;
    __asm volatile("mrs %0, cpsr" : "=r"(v));
    return v;
}
#define NB_GET_CPSR()       nb_get_cpsr()
#define NB_SET_BASEPRI(v)   __asm volatile("msr BASEPRI, %0" : : "r"((uint32_t)(v)) : "memory")
#define NB_LR()             ((uint32_t)(uintptr_t)__builtin_return_address(0))
#endif

/* @provenance RVA 0x2C0101B0 sub_2C0101B0 */
int nb_boot_reset_flags(int a1)
{
    if (a1 == 0) {
        if ((NB_READ32(NB_MMIO_SYS_FLAGS_A) & 1u) != 0) {
            NB_WRITE32(NB_MMIO_SYS_FLAGS_C, 1u);
        } else {
            NB_WRITE32(NB_MMIO_SYS_FLAGS_B, 1u);
            NB_WRITE32(NB_MMIO_SYS_FLAGS_A, 1u);
        }
    }
    return 0;
}

/* @provenance RVA 0x2C010230 sub_2C010230 */
void nb_irq_guard_clear_bit9(void)
{
    uint32_t cpsr = NB_GET_CPSR();

    if (cpsr != 64u) {
        NB_WRITE32(NB_STATE_FAULT_SITE, 0x2C01023Eu);
        NB_WRITE32(NB_STATE_FAULT_LR, NB_LR());
    }
    NB_SET_BASEPRI(64u);
    NB_WRITE32(NB_MMIO_SYSCFG_05C, NB_READ32(NB_MMIO_SYSCFG_05C) & ~0x200u);
    if (cpsr == 0u)
        NB_WRITE32(NB_STATE_FAULT_SITE, 0xFFFFFFFFu);
    NB_SET_BASEPRI(cpsr);
}

/* @provenance RVA 0x2C01026C sub_2C01026C */
void nb_irq_guard_set_bit10(void)
{
    uint32_t cpsr = NB_GET_CPSR();

    if (cpsr != 64u) {
        NB_WRITE32(NB_STATE_FAULT_SITE, 0x2C01027Au);
        NB_WRITE32(NB_STATE_FAULT_LR, NB_LR());
    }
    NB_SET_BASEPRI(64u);
    NB_WRITE32(NB_MMIO_SYSCFG_05C, NB_READ32(NB_MMIO_SYSCFG_05C) | 0x400u);
    if (cpsr == 0u)
        NB_WRITE32(NB_STATE_FAULT_SITE, 0xFFFFFFFFu);
    NB_SET_BASEPRI(cpsr);
}

/* @provenance RVA 0x2C0102A8 sub_2C0102A8 */
void nb_irq_guard_set_bit18(void)
{
    uint32_t cpsr = NB_GET_CPSR();

    if (cpsr != 64u) {
        NB_WRITE32(NB_STATE_FAULT_SITE, 0x2C0102B6u);
        NB_WRITE32(NB_STATE_FAULT_LR, NB_LR());
    }
    NB_SET_BASEPRI(64u);
    NB_WRITE32(NB_MMIO_SYSCFG_8001C, NB_READ32(NB_MMIO_SYSCFG_8001C) | 0x40000u);
    if (cpsr == 0u)
        NB_WRITE32(NB_STATE_FAULT_SITE, 0xFFFFFFFFu);
    NB_SET_BASEPRI(cpsr);
}

/* @provenance RVA 0x2C0102E4 sub_2C0102E4 */
int nb_set_region_base_ram(int a1)
{
    if (a1 != 0)
        NB_WRITE32(NB_MMIO_SYSCFG_064, 0x20000000u);
    else
        NB_WRITE32(NB_MMIO_SYSCFG_060, 0x20000000u);
    return 0;
}

/* @provenance RVA 0x2C0102F8 sub_2C0102F8 */
int nb_set_region_base_alias(int a1)
{
    if (a1 != 0)
        NB_WRITE32(NB_MMIO_SYSCFG_064, 0x40000000u);
    else
        NB_WRITE32(NB_MMIO_SYSCFG_060, 0x40000000u);
    return 0;
}

/* @provenance RVA 0x2C010308 sub_2C010308 */
int nb_set_syscfg_070(uint32_t a1)
{
    uint32_t v = NB_GET_CPSR();
    uint32_t encoded;

    if (a1 > 2u)
        return 1;
    if (a1 == 0u)
        encoded = 0;
    else if (a1 == 1u)
        encoded = 1;
    else
        encoded = 3;

    if (v != 64u) {
        NB_WRITE32(NB_STATE_FAULT_SITE, 0x2C010324u);
        NB_WRITE32(NB_STATE_FAULT_LR, NB_LR());
    }
    NB_SET_BASEPRI(64u);
    /* Stored as a byte in the original image (byte_200057FE). */
    NB_WRITE8(NB_STATE_MODE_BYTE, (uint8_t)a1);
    NB_WRITE32(NB_MMIO_SYSCFG_070,
               (NB_READ32(NB_MMIO_SYSCFG_070) & 0xFFF9FFFFu) | (encoded << 17));
    if (v == 0u)
        NB_WRITE32(NB_STATE_FAULT_SITE, 0xFFFFFFFFu);
    NB_SET_BASEPRI(v);
    return 0;
}

/* @provenance RVA 0x2C010364 sub_2C010364 */
int nb_set_syscfg_10c(int a1)
{
    uint32_t v = NB_GET_CPSR();

    if (a1 != 0) {
        if (a1 != 2)
            return 1;
        a1 = 3;
    }
    if (v != 64u) {
        NB_WRITE32(NB_STATE_FAULT_SITE, 0x2C01037Au);
        NB_WRITE32(NB_STATE_FAULT_LR, NB_LR());
    }
    NB_SET_BASEPRI(64u);
    NB_WRITE32(NB_MMIO_SYSCFG_10C,
               (NB_READ32(NB_MMIO_SYSCFG_10C) & 0x3FFFFFFFu) | ((uint32_t)a1 << 30));
    if (v == 0u)
        NB_WRITE32(NB_STATE_FAULT_SITE, 0xFFFFFFFFu);
    NB_SET_BASEPRI(v);
    return 0;
}
