/* Minimal STM32F411 SRAM PUF Capture Firmware
 * Reads uninitialised .puf_sram (4 KB at 0x20000000) and streams it over USART1.
 * Note: Must be power-cycled (VDD = 0V) between captures; soft reset retains SRAM.
 */
#include <stdint.h>

#define PUF_SRAM_BYTES 4096

/* Placed in NOLOAD section so Reset_Handler does not zero-initialise it */
__attribute__((section(".puf_sram")))
static volatile uint8_t puf_sram_region[PUF_SRAM_BYTES];

/* Minimal USART1 register definitions (PA9=TX, 115200 baud @ 16 MHz HSI) */
#define RCC_AHB1ENR   (*(volatile uint32_t *)0x40023830)
#define RCC_APB2ENR   (*(volatile uint32_t *)0x40023844)
#define GPIOA_MODER   (*(volatile uint32_t *)0x40020000)
#define GPIOA_AFRH    (*(volatile uint32_t *)0x40020024)
#define USART1_SR     (*(volatile uint32_t *)0x40011000)
#define USART1_DR     (*(volatile uint32_t *)0x40011004)
#define USART1_BRR    (*(volatile uint32_t *)0x40011008)
#define USART1_CR1    (*(volatile uint32_t *)0x4001100C)

static void uart1_init(void) {
    RCC_AHB1ENR |= (1U << 0);   /* GPIOA clock */
    RCC_APB2ENR |= (1U << 4);   /* USART1 clock */
    GPIOA_MODER &= ~(3U << 18);
    GPIOA_MODER |=  (2U << 18); /* PA9 AF */
    GPIOA_AFRH  &= ~(0xFU << 4);
    GPIOA_AFRH  |=  (7U << 4);  /* AF7 = USART1_TX */
    USART1_BRR = 139;           /* 16 MHz / 115200 ~= 139 */
    USART1_CR1 = (1U << 13) | (1U << 3); /* UE | TE */
}

static void uart1_putc(uint8_t c) {
    while (!(USART1_SR & (1U << 7))) {} /* TXE */
    USART1_DR = c;
}

static uint32_t crc32_update(uint32_t crc, uint8_t data) {
    crc ^= data;
    for (int i = 0; i < 8; i++) {
        crc = (crc >> 1) ^ (0xEDB88320U & (-(crc & 1U)));
    }
    return crc;
}

int main(void) {
    /* Snapshot raw SRAM before anything else */
    uint8_t snapshot[PUF_SRAM_BYTES];
    uint32_t crc = 0xFFFFFFFFU;
    for (int i = 0; i < PUF_SRAM_BYTES; i++) {
        uint8_t b = puf_sram_region[i];
        snapshot[i] = b;
        crc = crc32_update(crc, b);
    }
    crc ^= 0xFFFFFFFFU;

    uart1_init();

    /* Frame: "PUF0" + 2-byte length (LE) + payload + 4-byte CRC32 (LE) */
    const uint8_t magic[4] = {'P', 'U', 'F', '0'};
    for (int i = 0; i < 4; i++) uart1_putc(magic[i]);
    uart1_putc((uint8_t)(PUF_SRAM_BYTES & 0xFF));
    uart1_putc((uint8_t)((PUF_SRAM_BYTES >> 8) & 0xFF));
    for (int i = 0; i < PUF_SRAM_BYTES; i++) {
        uart1_putc(snapshot[i]);
        snapshot[i] = 0; /* Wipe local copy */
    }
    for (int i = 0; i < 4; i++) {
        uart1_putc((uint8_t)((crc >> (8 * i)) & 0xFF));
    }

    while (1) {}
}
