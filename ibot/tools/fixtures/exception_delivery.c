/* Windows x64 exception delivery through known, statically linked numerical code. */
#include <stdint.h>
#include <stdio.h>
#include <windows.h>
#include "exception_ranges.h"

typedef unsigned (*operation_fn)(unsigned);
typedef unsigned (*invoke_fn)(unsigned, operation_fn);
extern const unsigned char fixture_image[];
extern const unsigned char catch_return[];
extern unsigned catch_invoke(invoke_fn entry, unsigned value);

enum { recovery_value = 0x4a42c123, payload_marker = 0x426974 };
static const DWORD application_code = 0xe042494f;
uintptr_t saved_probe_rsp;
unsigned handler_landings, preserved_frames;
static unsigned should_raise, expected_argument, observed_argument, callback_count, filter_count;
struct frame_info { unsigned pc, begin, end, header; };
static struct frame_info inner, outer;
static unsigned depth;

int check_exception(EXCEPTION_POINTERS *pointers, void *frame) {
    const EXCEPTION_RECORD *record = pointers->ExceptionRecord;
    (void)frame;
    if (record->ExceptionCode != application_code || record->NumberParameters != 2 ||
        record->ExceptionInformation[0] != expected_argument ||
        record->ExceptionInformation[1] != payload_marker)
        return EXCEPTION_CONTINUE_SEARCH;
    ++filter_count;
    return EXCEPTION_EXECUTE_HANDLER;
}

static struct frame_info lookup_frame(void *address) {
    DWORD64 pc = (DWORD64)(uintptr_t)address;
    DWORD64 image_base = 0;
    const RUNTIME_FUNCTION *row = RtlLookupFunctionEntry(pc, &image_base, NULL);
    uintptr_t origin = (uintptr_t)fixture_image;
    if (!row || image_base != (uintptr_t)GetModuleHandleW(NULL))
        return (struct frame_info){0};
    return (struct frame_info){(unsigned)(pc - origin), (unsigned)(image_base + row->BeginAddress - origin),
        (unsigned)(image_base + row->EndAddress - origin), (unsigned)(image_base + row->UnwindData - origin)};
}

__attribute__((noinline)) unsigned checked_operation(unsigned value) {
    void *pc = __builtin_return_address(0), *frames[12];
    USHORT count = CaptureStackBackTrace(0, 12, frames, NULL);
    inner = lookup_frame(pc);
    outer = (struct frame_info){0};
    depth = 0;
    for (unsigned i = 0; i + 1 < count; ++i) {
        if (frames[i] != pc)
            continue;
        if (frames[i+1] == catch_return)
            depth = 1;
        else if (i + 2 < count && frames[i+2] == catch_return) {
            depth = 2;
            outer = lookup_frame(frames[i+1]);
        }
        break;
    }
    ++callback_count;
    observed_argument = value;
    if (should_raise) {
        ULONG_PTR arguments[] = {value, payload_marker};
        RaiseException(application_code, 0, 2, arguments);
    }
    return 3 * value + 17;
}

int main(void) {
    const unsigned inputs[] = {0, 1, 2, 3, 42, 255, 0x12345678u, 0xffffffefu};
    const unsigned entries[] = {SOURCE_ENTRY, TRANSLATED_ENTRY, SOURCE_BRIDGE, TRANSLATED_BRIDGE};
    printf("image_base %llu\n", (unsigned long long)(uintptr_t)GetModuleHandleW(NULL));
    for (unsigned e = 0; e < 4; ++e) {
        invoke_fn entry = (invoke_fn)(fixture_image + entries[e]);
        for (unsigned i = 0; i < sizeof(inputs)/sizeof(inputs[0]); ++i) {
            unsigned n = inputs[i];
            expected_argument = (n & 1) ? 2 * n + 9 : n + 5;
            unsigned normal = 3 * expected_argument + 17;
            normal = (n & 1) ? normal - n : normal + expected_argument;
            if (e >= 2)
                normal = (normal + n + 13) ^ (5 * n + 37);
            for (unsigned phase = 0; phase < 3; ++phase) {
                unsigned before_callbacks = callback_count, before_filters = filter_count;
                unsigned before_landings = handler_landings, before_frames = preserved_frames;
                should_raise = phase == 1;
                unsigned value = catch_invoke(entry, n);
                if (value != (should_raise ? recovery_value : normal) ||
                    callback_count != before_callbacks + 1 || observed_argument != expected_argument ||
                    filter_count != before_filters + should_raise ||
                    handler_landings != before_landings + should_raise ||
                    preserved_frames != before_frames + 1 || !inner.pc ||
                    depth != 1 + (unsigned)(e >= 2) || (e >= 2 && !outer.pc)) {
                    fprintf(stderr, "entry %u input %u phase %u value %u callbacks %u filters %u "
                            "landings %u restored %u depth %u\n", e, n, phase, value, callback_count,
                            filter_count, handler_landings, preserved_frames, depth);
                    return 1;
                }
                printf("%u %u %u %u %u %u %u %u %u %u %u %u %u\n", e, n, phase, value, observed_argument,
                       inner.pc, inner.begin, inner.end, inner.header, outer.pc, outer.begin, outer.end, outer.header);
            }
        }
    }
    return 0;
}
