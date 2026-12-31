.section .text.start
.global _start
_start:
    push {r4-r11, lr}
    bl main_entry
    pop {r4-r11, pc}
