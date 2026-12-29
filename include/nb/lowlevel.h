/* lowlevel.h -- reconstructed boot/system-control slice of the nordbuds3 image.
 *
 * Register names describe the observed VA; their hardware role is an inference
 * until differential execution against the original is available.
 */
#ifndef NB_LOWLEVEL_H
#define NB_LOWLEVEL_H

#include <stdint.h>

/* System-control / MMIO addresses observed in the decompiler dump. */
#define NB_MMIO_SYS_FLAGS_A   0x7FFA000u
#define NB_MMIO_SYS_FLAGS_B   0x7FFA004u
#define NB_MMIO_SYS_FLAGS_C   0x7FFA038u
#define NB_MMIO_SYSCFG_05C    0x4000005Cu
#define NB_MMIO_SYSCFG_060    0x40000060u
#define NB_MMIO_SYSCFG_064    0x40000064u
#define NB_MMIO_SYSCFG_070    0x40000070u
#define NB_MMIO_SYSCFG_10C    0x4000010Cu
#define NB_MMIO_SYSCFG_8001C  0x4008001Cu

/* RAM state slots in IDA's RAM segment. */
#define NB_STATE_FAULT_SITE   0x20005900u
#define NB_STATE_FAULT_LR     0x20005904u
#define NB_STATE_MODE_BYTE    0x200057FEu

int  nb_boot_reset_flags(int a1);                    /* 0x2C0101B0 */
void nb_irq_guard_clear_bit9(void);                  /* 0x2C010230 */
void nb_irq_guard_set_bit10(void);                   /* 0x2C01026C */
void nb_irq_guard_set_bit18(void);                   /* 0x2C0102A8 */
int  nb_set_region_base_ram(int a1);                 /* 0x2C0102E4 */
int  nb_set_region_base_alias(int a1);               /* 0x2C0102F8 */
int  nb_set_syscfg_070(uint32_t a1);                 /* 0x2C010308 */
int  nb_set_syscfg_10c(int a1);                      /* 0x2C010364 */

#endif /* NB_LOWLEVEL_H */
