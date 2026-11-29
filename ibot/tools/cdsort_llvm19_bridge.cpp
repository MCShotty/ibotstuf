#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

// The argument layout used by the LLVM 19 shared library.
namespace llvm {
template <typename T> struct ArrayRef {
    const T *data;
    std::size_t size;
};

namespace codelayout {
struct EdgeCount {
    std::uint64_t source;
    std::uint64_t target;
    std::uint64_t count;
};

struct CDSortConfig {
    unsigned cache_entries;
    unsigned cache_size;
    unsigned max_chain_size;
    double distance_power;
    double frequency_scale;
};

std::vector<std::uint64_t> computeCacheDirectedLayout(
    const CDSortConfig &, ArrayRef<std::uint64_t>, ArrayRef<std::uint64_t>,
    ArrayRef<EdgeCount>, ArrayRef<std::uint64_t>);
}
}

extern "C" std::size_t replay_cdsort(
    const llvm::codelayout::CDSortConfig *config, std::size_t nodes,
    const std::uint64_t *sizes, const std::uint64_t *counts,
    std::size_t edges, const llvm::codelayout::EdgeCount *calls,
    const std::uint64_t *offsets, std::uint64_t *output) {
    auto result = llvm::codelayout::computeCacheDirectedLayout(
        *config, {sizes, nodes}, {counts, nodes}, {calls, edges}, {offsets, edges});
    if (result.size() == nodes) {
        std::copy(result.begin(), result.end(), output);
    }
    return result.size();
}
