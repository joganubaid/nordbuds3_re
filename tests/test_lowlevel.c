/* Host behavioural tests for the reconstructed boot/system-control slice.
 * These check the observable register/state effects transcribed from the
 * Hex-Rays dump; they do not prove equivalence with the ARM originals. */
#include <assert.h>
#include <stdio.h>

#include "nb/lowlevel.h"
#include "host_bus.h"

#define CHECK(x) do { if (!(x)) { \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

static int test_boot_flags(void)
{
    nb_bus_reset();
    CHECK(nb_boot_reset_flags(1) == 0);
    CHECK(nb_write_count() == 0);

    nb_bus_reset();
    nb_write32(NB_MMIO_SYS_FLAGS_A, 0);
    CHECK(nb_boot_reset_flags(0) == 0);
    CHECK(nb_read32(NB_MMIO_SYS_FLAGS_B) == 1);
    CHECK(nb_read32(NB_MMIO_SYS_FLAGS_A) == 1);
    CHECK(nb_read32(NB_MMIO_SYS_FLAGS_C) == 0);

    nb_bus_reset();
    nb_write32(NB_MMIO_SYS_FLAGS_A, 1);
    CHECK(nb_boot_reset_flags(0) == 0);
    CHECK(nb_read32(NB_MMIO_SYS_FLAGS_C) == 1);
    CHECK(nb_read32(NB_MMIO_SYS_FLAGS_B) == 0);
    CHECK(nb_read32(NB_MMIO_SYS_FLAGS_A) == 1);
    return 0;
}

static int test_guards(void)
{
    nb_bus_reset();
    nb_write32(NB_MMIO_SYSCFG_05C, 0xFFFFFFFFu);
    nb_irq_guard_clear_bit9();
    CHECK((nb_read32(NB_MMIO_SYSCFG_05C) & 0x200u) == 0);
    CHECK(nb_read32(NB_MMIO_SYSCFG_05C) == 0xFFFFFDFFu);
    CHECK(nb_host_basepri == 64u);          /* normal CPSR path restores 64 */
    CHECK(nb_read32(NB_STATE_FAULT_SITE) == 0);

    nb_bus_reset();
    nb_host_cpsr = 0u;
    nb_host_lr = 0x12345678u;
    nb_irq_guard_set_bit10();
    CHECK((nb_read32(NB_MMIO_SYSCFG_05C) & 0x400u) != 0);
    CHECK(nb_read32(NB_STATE_FAULT_SITE) == 0xFFFFFFFFu);
    CHECK(nb_read32(NB_STATE_FAULT_LR) == 0x12345678u);
    CHECK(nb_host_basepri == 0u);            /* restored to entry CPSR */

    nb_bus_reset();
    nb_host_cpsr = 16u;
    nb_irq_guard_set_bit18();
    CHECK((nb_read32(NB_MMIO_SYSCFG_8001C) & 0x40000u) != 0);
    CHECK(nb_read32(NB_STATE_FAULT_SITE) == 0x2C0102B6u);
    CHECK(nb_host_basepri == 16u);
    return 0;
}

static int test_region_base(void)
{
    nb_bus_reset();
    CHECK(nb_set_region_base_ram(0) == 0);
    CHECK(nb_read32(NB_MMIO_SYSCFG_060) == 0x20000000u);
    CHECK(nb_set_region_base_ram(1) == 0);
    CHECK(nb_read32(NB_MMIO_SYSCFG_064) == 0x20000000u);

    CHECK(nb_set_region_base_alias(0) == 0);
    CHECK(nb_read32(NB_MMIO_SYSCFG_060) == 0x40000000u);
    CHECK(nb_set_region_base_alias(7) == 0);
    CHECK(nb_read32(NB_MMIO_SYSCFG_064) == 0x40000000u);
    return 0;
}

static int test_syscfg_070(void)
{
    nb_bus_reset();
    nb_write32(NB_MMIO_SYSCFG_070, 0xFFFFFFFFu);
    CHECK(nb_set_syscfg_070(0) == 0);
    CHECK(nb_read8(NB_STATE_MODE_BYTE) == 0);
    CHECK((nb_read32(NB_MMIO_SYSCFG_070) & 0x60000u) == 0);

    nb_bus_reset();
    nb_write32(NB_MMIO_SYSCFG_070, 0x00060000u);
    CHECK(nb_set_syscfg_070(2) == 0);        /* 2 encodes as 3 */
    CHECK(nb_read8(NB_STATE_MODE_BYTE) == 2);
    CHECK((nb_read32(NB_MMIO_SYSCFG_070) & 0x60000u) == 0x60000u);

    nb_bus_reset();
    CHECK(nb_set_syscfg_070(3) == 1);        /* >2 rejected */
    CHECK(nb_write_count() == 0);
    return 0;
}

static int test_syscfg_10c(void)
{
    nb_bus_reset();
    nb_write32(NB_MMIO_SYSCFG_10C, 0xFFFFFFFFu);
    CHECK(nb_set_syscfg_10c(0) == 0);
    CHECK((nb_read32(NB_MMIO_SYSCFG_10C) & 0xC0000000u) == 0);

    nb_bus_reset();
    CHECK(nb_set_syscfg_10c(1) == 1);
    CHECK(nb_write_count() == 0);

    nb_bus_reset();
    CHECK(nb_set_syscfg_10c(2) == 0);
    CHECK((nb_read32(NB_MMIO_SYSCFG_10C) & 0xC0000000u) == 0xC0000000u);
    return 0;
}

int main(void)
{
    if (test_boot_flags() || test_guards() || test_region_base() ||
        test_syscfg_070() || test_syscfg_10c())
        return 1;
    puts("host tests: 5 groups passed (8 reconstructed functions)");
    return 0;
}
