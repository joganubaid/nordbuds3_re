#ifndef NB_HOST_BUS_H
#define NB_HOST_BUS_H

#include <stdint.h>

/* Host model of the flattened address space.  MMIO registers are kept in a
 * small sparse table; the IDA RAM segment is a flat byte array. */
#define NB_RAM_BASE     0x20000000u
#define NB_RAM_SIZE     0x00050000u

extern uint32_t nb_host_cpsr;      /* models __get_CPSR() */
extern uint32_t nb_host_basepri;   /* records the last BASEPRI write */
extern uint32_t nb_host_lr;        /* models the caller's LR */

void     nb_bus_reset(void);
uint32_t nb_read32(uint32_t addr);
void     nb_write32(uint32_t addr, uint32_t value);
void     nb_write8(uint32_t addr, uint8_t value);
uint8_t  nb_read8(uint32_t addr);
unsigned nb_write_count(void);

#endif
