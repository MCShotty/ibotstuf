typedef int (*callback)(int);

#define KEEP __attribute__((noinline, noclone))

KEEP int tail_low(int value) {
    return (value * 3 + 5) ^ 17;
}

KEEP int tail_high(int value) {
    return (value * 5 - 9) ^ 23;
}

#ifdef CFG_ORDER_CONTROL
extern int tail_dispatch(callback function, int value);
#else
#if CALL_ADJUST
__attribute__((noipa)) static int adjust_value(int value) {
    return (value * 3 + 5) ^ 42;
}
#endif

KEEP int tail_dispatch(callback function, int value) {
#if GUARDED
    if (value < 0)
        return value + 2;
#endif
#if CALL_ADJUST
    return function(adjust_value(value));
#elif RESTORE_REGISTER
    volatile int argument = value + 1;
    return function(argument);
#else
    return function(value + 1);
#endif
}
#endif

extern int tail_switch(unsigned);

KEEP int tail_driver(unsigned choose, int value) {
    callback function = choose ? tail_high : tail_low;
    int result = tail_dispatch(function, value);
    return result + tail_switch((unsigned)value & 3);
}

/* Keep DIR64 relocations for the two callback addresses in this PE. */
static callback const callback_addresses[] __attribute__((used)) = {tail_low, tail_high};
