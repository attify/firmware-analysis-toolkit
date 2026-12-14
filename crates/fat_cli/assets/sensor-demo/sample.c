// Original, freestanding Cortex-M3 demo for QEMU mps2-an385, UART0.
// No operating system, board I/O, semihosting, network, or library calls.
typedef unsigned int u32;
#define REG(a) (*(volatile u32 *)(a))
#define DATA REG(0x40004000)
#define STATE REG(0x40004004)
#define CTRL REG(0x40004008)
#define IRQ_STATUS REG(0x4000400c)
#define DIV REG(0x40004010)
#define NVIC_ENABLE REG(0xe000e100)
static void tx(const char *s) {
    while (*s) {
        while (STATE & 1u) {}
        DATA = (unsigned char)*s++;
    }
}
static void rx_irq(void) {
    u32 sample = DATA & 255u;
    IRQ_STATUS = 2u;
    tx(sample < '5' ? "IRQ LOW\n" : "IRQ HIGH\n");
}
static void systick(void) {}
static void unexpected(void) { for (;;) __asm volatile ("wfi"); }
void reset(void) {
    DIV = 217;
    CTRL = 11;  // TX, RX and RX interrupt generation
#ifndef MASK_RECEIVER
    NVIC_ENABLE = 1;  // Route external interrupt 0 to the CPU
#endif
    // Keep a periodic event while the CPU sleeps and the host connects.
    REG(0xe000e014) = 249999u;
    REG(0xe000e018) = 0;
    REG(0xe000e010) = 7;
    tx("READY\n");
#ifdef MASK_RECEIVER
    while (!(STATE & 2u)) {}
    tx("RX PENDING\n");
#endif
    for (;;) __asm volatile ("wfi");
}
__attribute__((section(".vectors"), used))
void (*const vectors[48])(void) = {
    [0] = (void (*)(void))0x20004000, [1] = reset,
    [2 ... 6] = unexpected, [11 ... 12] = unexpected,
    [14] = unexpected, [15] = systick, [16] = rx_irq, [17 ... 47] = unexpected
};
