; Exact hand-assembled x86-64 kernels for Core 0 P-Core iBOT benchmarks
; Windows x64 ABI:
;   rcx = arg1, rdx = arg2, r8 = arg3, r9 = arg4
;   Non-volatile: rbx, rbp, rdi, rsi, r12-r15
;   Volatile: rax, rcx, rdx, r8, r9, r10, r11

BENCHTEXT SEGMENT ALIGN(64) 'CODE'

; ---------------------------------------------------------------------------
; Helper macros for the 4 exact conditional-shift sequences
; Input:  r8 = limit (64-bit), eax = prev_length (cmp eax, 8 already executed)
;         CF = 1 if eax < 8 (skip shift), CF = 0 if eax >= 8 (apply shr r8d, 2)
; Clobbers: r10 (BMI2 only), flags, temp stack [rsp-16..rsp-1] (Intel/SETAE)
; ---------------------------------------------------------------------------

; Intel 43-byte exact sequence from ibtpgo64.dll (zlib-branch-rate.json):
;   48 8d 64 24 f0        lea    rsp, [rsp-16]
;   0f 92 44 24 09        setb   byte ptr [rsp+9]
;   80 44 24 09 00        add    byte ptr [rsp+9], 0
;   0f 94 44 24 08        sete   byte ptr [rsp+8]
;   4c 89 04 24           mov    qword ptr [rsp], r8
;   41 c1 e8 02           shr    r8d, 2
;   80 7c 24 08 01        cmp    byte ptr [rsp+8], 1
;   4c 0f 45 04 24        cmovne r8, qword ptr [rsp]
;   48 8d 64 24 10        lea    rsp, [rsp+16]
INTEL_43B MACRO
    BYTE 048h, 08dh, 064h, 024h, 0f0h
    BYTE 00fh, 092h, 044h, 024h, 009h
    BYTE 080h, 044h, 024h, 009h, 000h
    BYTE 00fh, 094h, 044h, 024h, 008h
    BYTE 04ch, 089h, 004h, 024h
    BYTE 041h, 0c1h, 0e8h, 002h
    BYTE 080h, 07ch, 024h, 008h, 001h
    BYTE 04ch, 00fh, 045h, 004h, 024h
    BYTE 048h, 08dh, 064h, 024h, 010h
ENDM

; SETAE 33-byte replacement (eliminates setb/add/sete detour):
;   48 8d 64 24 f0        lea    rsp, [rsp-16]
;   0f 93 44 24 08        setae  byte ptr [rsp+8]
;   4c 89 04 24           mov    qword ptr [rsp], r8
;   41 c1 e8 02           shr    r8d, 2
;   80 7c 24 08 01        cmp    byte ptr [rsp+8], 1
;   4c 0f 45 04 24        cmovne r8, qword ptr [rsp]
;   48 8d 64 24 10        lea    rsp, [rsp+16]
SETAE_33B MACRO
    BYTE 048h, 08dh, 064h, 024h, 0f0h
    BYTE 00fh, 093h, 044h, 024h, 008h
    BYTE 04ch, 089h, 004h, 024h
    BYTE 041h, 0c1h, 0e8h, 002h
    BYTE 080h, 07ch, 024h, 008h, 001h
    BYTE 04ch, 00fh, 045h, 004h, 024h
    BYTE 048h, 08dh, 064h, 024h, 010h
ENDM

; BMI2 15-byte replacement:
;   41 ba 02 00 00 00     mov    r10d, 2
;   c4 42 2b f7 d0        shrx   r10d, r8d, r10d
;   4d 0f 43 c2           cmovae r8, r10
; (Verified below via objdump & register equivalence check!)
BMI2_15B MACRO
    mov     r10d, 2
    shrx    r10d, r8d, r10d
    cmovae  r8, r10
ENDM

; ===========================================================================
; Register equivalence check functions:
;   uint64_t reg_check_*(uint64_t r8_val, uint32_t decision_eax)
;   rcx = r8_val, edx = decision_eax -> returns resulting r8 in rax
; ===========================================================================

ALIGN 16
reg_check_branch PROC
    sub     rsp, 40
    mov     r8, rcx
    mov     eax, edx
    cmp     eax, 8
    BYTE 00fh, 083h
    DD      rc_br_shift - rc_br_after_jcc
rc_br_after_jcc:
rc_br_join:
    mov     rax, r8
    add     rsp, 40
    ret
rc_br_shift:
    shr     r8d, 2
    jmp     rc_br_join
reg_check_branch ENDP

ALIGN 16
reg_check_intel PROC
    sub     rsp, 40
    mov     r8, rcx
    mov     eax, edx
    cmp     eax, 8
    INTEL_43B
    mov     rax, r8
    add     rsp, 40
    ret
reg_check_intel ENDP

ALIGN 16
reg_check_setae PROC
    sub     rsp, 40
    mov     r8, rcx
    mov     eax, edx
    cmp     eax, 8
    SETAE_33B
    mov     rax, r8
    add     rsp, 40
    ret
reg_check_setae ENDP

ALIGN 16
reg_check_bmi2 PROC
    sub     rsp, 40
    mov     r8, rcx
    mov     eax, edx
    cmp     eax, 8
    BMI2_15B
    mov     rax, r8
    add     rsp, 40
    ret
reg_check_bmi2 ENDP

; ===========================================================================
; Independent throughput loops:
;   uint64_t indep_*(const indep_entry_t *entries, uint64_t count)
;   struct indep_entry_t { uint64_t limit; uint32_t decision; uint32_t pad; }; (16 B)
;   rcx = entries, rdx = count -> returns checksum in rax
; ===========================================================================

ALIGN 64
indep_branch PROC
    push    r12
    sub     rsp, 32
    xor     r12, r12
    test    rdx, rdx
    jz      ib_done
ALIGN 64
ib_loop:
    mov     r8, qword ptr [rcx]
    mov     eax, dword ptr [rcx+8]
    cmp     eax, 8
    BYTE 00fh, 083h
    DD      ib_shift - ib_after_jcc
ib_after_jcc:
ib_join:
    add     r12, r8
    add     rcx, 16
    dec     rdx
    jnz     ib_loop
    jmp     ib_done
ALIGN 16
ib_shift:
    shr     r8d, 2
    jmp     ib_join
ib_done:
    mov     rax, r12
    add     rsp, 32
    pop     r12
    ret
indep_branch ENDP

ALIGN 64
indep_intel PROC
    push    r12
    sub     rsp, 32
    xor     r12, r12
    test    rdx, rdx
    jz      ii_done
ALIGN 64
ii_loop:
    mov     r8, qword ptr [rcx]
    mov     eax, dword ptr [rcx+8]
    cmp     eax, 8
    INTEL_43B
    add     r12, r8
    add     rcx, 16
    dec     rdx
    jnz     ii_loop
ii_done:
    mov     rax, r12
    add     rsp, 32
    pop     r12
    ret
indep_intel ENDP

ALIGN 64
indep_setae PROC
    push    r12
    sub     rsp, 32
    xor     r12, r12
    test    rdx, rdx
    jz      is_done
ALIGN 64
is_loop:
    mov     r8, qword ptr [rcx]
    mov     eax, dword ptr [rcx+8]
    cmp     eax, 8
    SETAE_33B
    add     r12, r8
    add     rcx, 16
    dec     rdx
    jnz     is_loop
is_done:
    mov     rax, r12
    add     rsp, 32
    pop     r12
    ret
indep_setae ENDP

ALIGN 64
indep_bmi2 PROC
    push    r12
    sub     rsp, 32
    xor     r12, r12
    test    rdx, rdx
    jz      im_done
ALIGN 64
im_loop:
    mov     r8, qword ptr [rcx]
    mov     eax, dword ptr [rcx+8]
    cmp     eax, 8
    BMI2_15B
    add     r12, r8
    add     rcx, 16
    dec     rdx
    jnz     im_loop
im_done:
    mov     rax, r12
    add     rsp, 32
    pop     r12
    ret
indep_bmi2 ENDP

; ===========================================================================
; Dependent pointer-chase loops:
;   uint64_t dep_*_*(const dep_entry_t *base, uint64_t count)
;   struct dep_entry_t { uint32_t limit; uint32_t decision; uint64_t next_off; }; (16 B)
;   rcx = current ptr (starts at base), rdi = base, rdx = count, r9 = 0
;   Offset alone: xor r11, r9 (r9=0)
;   Offset needs R8: xor r11, r8 (next_off was pre-XORed with expected r8)
; ===========================================================================

DEP_ALONE_BODY MACRO label_prefix, var_macro, is_branch
    push    r12
    push    rdi
    sub     rsp, 32
    mov     rdi, rcx
    xor     r12, r12
    xor     r9, r9
    test    rdx, rdx
    jz      label_prefix&_done
ALIGN 64
label_prefix&_loop:
    mov     r8d, dword ptr [rcx]
    mov     eax, dword ptr [rcx+4]
    cmp     eax, 8
IF is_branch
    BYTE 00fh, 083h
    DD      label_prefix&_shift - label_prefix&_after_jcc
label_prefix&_after_jcc:
label_prefix&_join:
ELSE
    var_macro
ENDIF
    add     r12, r8
    mov     r11, qword ptr [rcx+8]
    xor     r11, r9
    lea     rcx, [rdi+r11]
    dec     rdx
    jnz     label_prefix&_loop
    jmp     label_prefix&_done
IF is_branch
ALIGN 16
label_prefix&_shift:
    shr     r8d, 2
    jmp     label_prefix&_join
ENDIF
label_prefix&_done:
    mov     rax, r12
    add     rsp, 32
    pop     rdi
    pop     r12
    ret
ENDM

DEP_R8_BODY MACRO label_prefix, var_macro, is_branch
    push    r12
    push    rdi
    sub     rsp, 32
    mov     rdi, rcx
    xor     r12, r12
    test    rdx, rdx
    jz      label_prefix&_done
ALIGN 64
label_prefix&_loop:
    mov     r8d, dword ptr [rcx]
    mov     eax, dword ptr [rcx+4]
    cmp     eax, 8
IF is_branch
    BYTE 00fh, 083h
    DD      label_prefix&_shift - label_prefix&_after_jcc
label_prefix&_after_jcc:
label_prefix&_join:
ELSE
    var_macro
ENDIF
    add     r12, r8
    mov     r11, qword ptr [rcx+8]
    xor     r11, r8
    lea     rcx, [rdi+r11]
    dec     rdx
    jnz     label_prefix&_loop
    jmp     label_prefix&_done
IF is_branch
ALIGN 16
label_prefix&_shift:
    shr     r8d, 2
    jmp     label_prefix&_join
ENDIF
label_prefix&_done:
    mov     rax, r12
    add     rsp, 32
    pop     rdi
    pop     r12
    ret
ENDM

ALIGN 64
dep_alone_branch PROC
    DEP_ALONE_BODY dab, INTEL_43B, 1
dep_alone_branch ENDP

ALIGN 64
dep_alone_intel PROC
    DEP_ALONE_BODY dai, INTEL_43B, 0
dep_alone_intel ENDP

ALIGN 64
dep_alone_setae PROC
    DEP_ALONE_BODY das, SETAE_33B, 0
dep_alone_setae ENDP

ALIGN 64
dep_alone_bmi2 PROC
    DEP_ALONE_BODY dam, BMI2_15B, 0
dep_alone_bmi2 ENDP

ALIGN 64
dep_r8_branch PROC
    DEP_R8_BODY drb, INTEL_43B, 1
dep_r8_branch ENDP

ALIGN 64
dep_r8_intel PROC
    DEP_R8_BODY dri, INTEL_43B, 0
dep_r8_intel ENDP

ALIGN 64
dep_r8_setae PROC
    DEP_R8_BODY drs, SETAE_33B, 0
dep_r8_setae ENDP

ALIGN 64
dep_r8_bmi2 PROC
    DEP_R8_BODY drm, BMI2_15B, 0
dep_r8_bmi2 ENDP

BENCHTEXT ENDS
END
