// Synthetic STM32F4 Discovery firmware for Renode. No physical board required.
#include <stdint.h>

#define REG(address) (*(volatile uint32_t *)(address))
#define UART_SR REG(0x40004400)
#define UART_DR REG(0x40004404)
#define UART_BRR REG(0x40004408)
#define UART_CR1 REG(0x4000440c)
#define I2C_CR1 REG(0x40005400)
#define I2C_CR2 REG(0x40005404)
#define I2C_DR REG(0x40005410)
#define I2C_SR1 REG(0x40005414)
#define I2C_SR2 REG(0x40005418)

void reset(void);
static void request_sample(void);
static void trap(void) { for (;;) {} }

__attribute__((used, section(".vectors")))
const uintptr_t vectors[64] = {
    [0] = 0x20004000,
    [1] = (uintptr_t)reset,
    [2 ... 53] = (uintptr_t)trap,
    [16 + 38] = (uintptr_t)request_sample,  // USART2 interrupt
    [55 ... 63] = (uintptr_t)trap,
};

static void send(char c) {
    while (!(UART_SR & (1u << 7))) {}
    UART_DR = c;
}

static void write_line(const char *s) {
    while (*s) send(*s++);
    send('\n');
}

static int temperature(void) {
    // Single-byte read from TMP103 register 0 (power-on pointer).
    I2C_CR1 = 1 | (1u << 8);  // START
    while (!(I2C_SR1 & 1)) {}
    I2C_DR = (0x70 << 1) | 1;
    for (;;) {
        uint32_t status = I2C_SR1;
        if (status & (1u << 10)) {  // Address not acknowledged.
            I2C_SR1 = 0;
            return -1;
        }
        if (status & 2) break;
    }
    (void)I2C_SR2;  // Clear ADDR after reading SR1.
    I2C_CR1 = 1 | (1u << 9);  // STOP
    while (!(I2C_SR1 & (1u << 6))) {}
    return I2C_DR & 0xff;
}

static volatile int high;

static void request_sample(void) {
    if (UART_DR != '?') return;
    int celsius = temperature();
    if (celsius < 0) {
        write_line("NO SENSOR");
        return;
    }
    if (celsius >= 25) high = 1;
    if (celsius <= 23) high = 0;
    send('0' + celsius / 10);
    send('0' + celsius % 10);
    write_line(high ? " HIGH" : " NORMAL");
}

void reset(void) {
    REG(0x40023840) |= (1u << 17) | (1u << 21);  // APB1 USART2 + I2C1
    UART_BRR = 139;
    UART_CR1 = (1u << 13) | (1u << 5) | (1u << 3) | (1u << 2);
    I2C_CR2 = 16;
    I2C_CR1 = 1;

    high = 0;
    REG(0xe000e104) = 1u << (38 - 32);  // Enable USART2 IRQ in NVIC.
    write_line("READY");
    for (;;) __asm__ volatile("wfi");
}
