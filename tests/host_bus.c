#include "host_bus.h"

#include <string.h>

uint32_t nb_host_cpsr = 64u;
uint32_t nb_host_basepri = 0u;
uint32_t nb_host_lr = 0u;

static uint8_t ram[NB_RAM_SIZE];

struct nb_mmio_cell {
    uint32_t addr;
    uint32_t value;
};
static struct nb_mmio_cell mmio[128];
static unsigned mmio_count;
static unsigned writes;

void nb_bus_reset(void)
{
    memset(ram, 0, sizeof(ram));
    memset(mmio, 0, sizeof(mmio));
    mmio_count = 0;
    writes = 0;
    nb_host_cpsr = 64u;
    nb_host_basepri = 0u;
    nb_host_lr = 0u;
}

static struct nb_mmio_cell *cell(uint32_t addr, int create)
{
    unsigned i;
    for (i = 0; i < mmio_count; i++)
        if (mmio[i].addr == addr)
            return &mmio[i];
    if (!create || mmio_count >= sizeof(mmio) / sizeof(mmio[0]))
        return 0;
    mmio[mmio_count].addr = addr;
    mmio[mmio_count].value = 0;
    return &mmio[mmio_count++];
}

uint32_t nb_read32(uint32_t addr)
{
    if (addr >= NB_RAM_BASE && addr + 4 <= NB_RAM_BASE + NB_RAM_SIZE) {
        uint32_t v;
        memcpy(&v, &ram[addr - NB_RAM_BASE], 4);
        return v;
    }
    {
        struct nb_mmio_cell *c = cell(addr, 0);
        return c ? c->value : 0u;
    }
}

void nb_write32(uint32_t addr, uint32_t value)
{
    writes++;
    if (addr >= NB_RAM_BASE && addr + 4 <= NB_RAM_BASE + NB_RAM_SIZE) {
        memcpy(&ram[addr - NB_RAM_BASE], &value, 4);
        return;
    }
    {
        struct nb_mmio_cell *c = cell(addr, 1);
        if (c)
            c->value = value;
    }
}

void nb_write8(uint32_t addr, uint8_t value)
{
    writes++;
    if (addr >= NB_RAM_BASE && addr < NB_RAM_BASE + NB_RAM_SIZE) {
        ram[addr - NB_RAM_BASE] = value;
        return;
    }
    {
        struct nb_mmio_cell *c = cell(addr & ~3u, 1);
        if (c) {
            uint32_t shift = 8u * (addr & 3u);
            c->value = (c->value & ~(0xFFu << shift)) | ((uint32_t)value << shift);
        }
    }
}

uint8_t nb_read8(uint32_t addr)
{
    if (addr >= NB_RAM_BASE && addr < NB_RAM_BASE + NB_RAM_SIZE)
        return ram[addr - NB_RAM_BASE];
    {
        struct nb_mmio_cell *c = cell(addr & ~3u, 0);
        return c ? (uint8_t)(c->value >> (8u * (addr & 3u))) : 0u;
    }
}

unsigned nb_write_count(void)
{
    return writes;
}
