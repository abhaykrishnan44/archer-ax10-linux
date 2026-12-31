typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

#define PERF_BASE   0xff800000u
#define HSSPI_BASE  (PERF_BASE + 0x1000u)
#define UART_BASE   (PERF_BASE + 0x12000u)

#define UART_DR     (*(volatile u32 *)(UART_BASE + 0x00))
#define UART_FR     (*(volatile u32 *)(UART_BASE + 0x18))
#define UART_IBRD   (*(volatile u32 *)(UART_BASE + 0x24))
#define UART_FBRD   (*(volatile u32 *)(UART_BASE + 0x28))
#define UART_LCR_H  (*(volatile u32 *)(UART_BASE + 0x2c))
#define UART_CR     (*(volatile u32 *)(UART_BASE + 0x30))

#define HS_GLOBAL   (*(volatile u32 *)(HSSPI_BASE + 0x00))
#define HS_FCTRL    (*(volatile u32 *)(HSSPI_BASE + 0x14))
#define HS_FADDR    (*(volatile u32 *)(HSSPI_BASE + 0x18))
#define PP0_CMD     (*(volatile u32 *)(HSSPI_BASE + 0x80))
#define PP0_STATUS  (*(volatile u32 *)(HSSPI_BASE + 0x84))
#define PROF1_CLK   (*(volatile u32 *)(HSSPI_BASE + 0x120))
#define PROF1_SIG   (*(volatile u32 *)(HSSPI_BASE + 0x124))
#define PROF1_MODE  (*(volatile u32 *)(HSSPI_BASE + 0x128))
#define PP0_FIFO    ((volatile u8 *)(HSSPI_BASE + 0x200))

#define HS_SPI_OP_READ          3u
#define HS_SPI_PROFILE_PP1      1u
#define HS_SPI_COMMAND_START    1u
#define HS_SPI_SOURCE_BUSY      (1u << 1)
#define HS_SPI_PREPEND_SHIFT    24u
#define HS_SPI_SS_SHIFT         12u
#define HS_SPI_PROF_SHIFT       8u
#define HS_SPI_CLK_20MHZ_WORD   ((1u << 15) | 204u) /* 200MHz/10 = 20MHz, 2048/10 = 204 */
#define HS_SPI_SIG_LATCH_RISE   (1u << 12)
#define HS_SPI_CLK_GATE_SSOFF   (1u << 16)

static void delay_loops(volatile u32 n) {
    while (n--) {
        __asm__ volatile("nop");
    }
}

static void uart_putc(u8 c) {
    while (UART_FR & (1u << 5)) {} /* TXFF */
    UART_DR = c;
}

static void uart_flush(void) {
    while (UART_FR & (1u << 3)) {} /* BUSY */
}

static u8 uart_getc(void) {
    while (UART_FR & (1u << 4)) {} /* RXFE */
    return (u8)(UART_DR & 0xff);
}

static void uart_set_baud(u32 ibrd, u32 fbrd) {
    uart_flush();
    u32 cr = UART_CR;
    UART_CR = 0;
    delay_loops(50000);
    UART_IBRD = ibrd;
    UART_FBRD = fbrd;
    UART_LCR_H = 0x70; /* 8N1, FIFO enable */
    UART_CR = cr ? cr : 0x0301; /* UARTEN | TXE | RXE */
    delay_loops(50000);
}

static void uart_puts(const char *s) {
    while (*s) {
        if (*s == '\n') uart_putc('\r');
        uart_putc((u8)*s++);
    }
}

static void uart_hex8(u8 v) {
    static const char h[] = "0123456789abcdef";
    uart_putc((u8)h[(v >> 4) & 0xf]);
    uart_putc((u8)h[v & 0xf]);
}

static void uart_hex32(u32 v) {
    uart_hex8((u8)(v >> 24));
    uart_hex8((u8)(v >> 16));
    uart_hex8((u8)(v >> 8));
    uart_hex8((u8)v);
}

static void spi_read_cmd(const u8 *tx, int txlen, u8 *rx, int rxlen) {
    PROF1_CLK = HS_SPI_CLK_20MHZ_WORD;
    PROF1_SIG = (PROF1_SIG & ~((1u << 13) | (1u << 16))) | HS_SPI_SIG_LATCH_RISE;
    PROF1_MODE = ((u32)(txlen & 0xf) << HS_SPI_PREPEND_SHIFT) | 0xffu;

    u16 msg = (u16)((HS_SPI_OP_READ << 13) | (u16)rxlen);
    PP0_FIFO[0] = (u8)((msg >> 8) & 0xff);
    PP0_FIFO[1] = (u8)(msg & 0xff);
    for (int i = 0; i < txlen; i++) {
        PP0_FIFO[2 + i] = tx[i];
    }

    PP0_CMD = (0u << HS_SPI_SS_SHIFT) | (HS_SPI_PROFILE_PP1 << HS_SPI_PROF_SHIFT) | HS_SPI_COMMAND_START;
    while (PP0_STATUS & HS_SPI_SOURCE_BUSY) {}

    for (int i = 0; i < rxlen; i++) {
        rx[i] = PP0_FIFO[i];
    }
}

static void spi_read_flash(u32 addr, u8 *buf, int len) {
    while (len > 0) {
        int chunk = len > 256 ? 256 : len;
        u8 cmd[4] = { 0x03, (u8)(addr >> 16), (u8)(addr >> 8), (u8)(addr) };
        spi_read_cmd(cmd, 4, buf, chunk);
        addr += (u32)chunk;
        buf += chunk;
        len -= chunk;
    }
}

static u32 crc32_update(u32 crc, const u8 *buf, u32 len) {
    for (u32 i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
        }
    }
    return crc;
}

static void dump_hex_sample(u32 addr) {
    u8 buf[64];
    spi_read_flash(addr, buf, 64);
    uart_puts("OFF "); uart_hex32(addr); uart_puts(":\n");
    for (int i = 0; i < 64; i += 16) {
        uart_hex32(addr + (u32)i); uart_puts(": ");
        for (int j = 0; j < 16; j++) {
            uart_hex8(buf[i + j]); uart_putc(' ');
        }
        uart_putc('\n');
    }
}

static void send_info(void) {
    u8 cmd = 0x9f;
    u8 id[3] = {0, 0, 0};
    spi_read_cmd(&cmd, 1, id, 3);
    uart_puts("JEDEC: ");
    uart_hex8(id[0]); uart_putc(' '); uart_hex8(id[1]); uart_putc(' '); uart_hex8(id[2]);
    uart_puts("\nHS_GLOBAL: "); uart_hex32(HS_GLOBAL);
    uart_puts("\nHS_FCTRL:  "); uart_hex32(HS_FCTRL);
    uart_puts("\nHS_FADDR:  "); uart_hex32(HS_FADDR);
    uart_puts("\nUART_IBRD: "); uart_hex32(UART_IBRD);
    uart_puts("\nUART_FBRD: "); uart_hex32(UART_FBRD);
    uart_puts("\n");
    dump_hex_sample(0x000000);
    dump_hex_sample(0x040100);
}

static void stream_flash(u32 start, u32 total, u32 ibrd, u32 fbrd) {
    static u8 chunk[65536];
    uart_puts("SWITCHING\n");
    uart_flush();
    if (ibrd) uart_set_baud(ibrd, fbrd);

    /* Wait for host sync byte 'G' */
    while (uart_getc() != 'G') {}
    uart_puts("SYNC\n");

    u32 offset = start;
    u32 end = start + total;
    while (offset < end) {
        u32 len = end - offset;
        if (len > sizeof(chunk)) len = sizeof(chunk);
        spi_read_flash(offset, chunk, (int)len);
        u32 crc = crc32_update(0xffffffffu, chunk, len) ^ 0xffffffffu;
        uart_puts("BLK ");
        uart_hex32(offset); uart_putc(' ');
        uart_hex32(len); uart_putc(' ');
        uart_hex32(crc); uart_putc('\n');
        uart_flush();
        for (u32 i = 0; i < len; i++) {
            uart_putc(chunk[i]);
        }
        uart_flush();
        /* Wait for 'K' ack (or 'R' to resend this block, 'A' to abort) */
        for (;;) {
            u8 ack = uart_getc();
            if (ack == 'K') {
                offset += len;
                break;
            } else if (ack == 'R') {
                break;
            } else if (ack == 'A') {
                if (ibrd) uart_set_baud(27, 8);
                uart_puts("ABORT\n");
                return;
            }
        }
    }
    uart_puts("DONE\n");
    uart_flush();
    if (ibrd) uart_set_baud(27, 8);
    uart_puts("BACK115200\n");
}

void main_entry(void) {
    u32 orig_ibrd = UART_IBRD;
    u32 orig_fbrd = UART_FBRD;
    uart_puts("\n=== AX10 RO HSSPI DUMPER ===\n");
    send_info();
    for (;;) {
        uart_puts(">");
        u8 c = uart_getc();
        if (c == 'i') {
            uart_puts("\n");
            send_info();
        } else if (c == 'f') {
            /* 50MHz / (16 * 921600) = 3.3908 -> IBRD=3, FBRD=25 */
            stream_flash(0, 16u * 1024u * 1024u, 3, 25);
            uart_set_baud(orig_ibrd, orig_fbrd);
        } else if (c == 's') {
            /* 115200 safe dump of first 256KB */
            stream_flash(0, 256u * 1024u, 0, 0);
        } else if (c == 'h') {
            /* 50MHz / (16 * 1500000) = 2.0833 -> IBRD=2, FBRD=5 */
            stream_flash(0, 16u * 1024u * 1024u, 2, 5);
            uart_set_baud(orig_ibrd, orig_fbrd);
        } else if (c == 'q') {
            uart_puts("\nBYE\n");
            uart_flush();
            return;
        }
    }
}
