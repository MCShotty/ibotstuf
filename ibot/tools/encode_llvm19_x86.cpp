// Decode x86-64 code and encode MC instructions using upstream LLVM's Windows target.
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/MC/MCAsmInfo.h"
#include "llvm/MC/MCCodeEmitter.h"
#include "llvm/MC/MCContext.h"
#include "llvm/MC/MCDisassembler/MCDisassembler.h"
#include "llvm/MC/MCExpr.h"
#include "llvm/MC/MCFixup.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstrInfo.h"
#include "llvm/MC/MCRegisterInfo.h"
#include "llvm/MC/MCSubtargetInfo.h"
#include "llvm/MC/MCTargetOptions.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

#ifdef IBOT_LLVM19_X86_FOLD_TABLES
#include "llvm/Support/X86FoldTablesUtils.h"
#endif

#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" void LLVMInitializeX86TargetInfo();
extern "C" void LLVMInitializeX86TargetMC();
extern "C" void LLVMInitializeX86Disassembler();

#ifdef IBOT_LLVM19_X86_FOLD_TABLES
// The LLVM 19 x86 backend archive contains these interfaces. Its internal
// X86InstrFoldTables.h is omitted from the installed development headers.
namespace llvm {
struct X86FoldTableEntry {
  unsigned KeyOp;
  unsigned DstOp;
  uint16_t Flags;

  bool operator<(const X86FoldTableEntry &RHS) const {
    return KeyOp < RHS.KeyOp;
  }
  bool operator==(const X86FoldTableEntry &RHS) const {
    return KeyOp == RHS.KeyOp;
  }
  friend bool operator<(const X86FoldTableEntry &TE, unsigned Opcode) {
    return TE.KeyOp < Opcode;
  }
};

const X86FoldTableEntry *lookupUnfoldTable(unsigned MemOp);
const X86FoldTableEntry *lookupTwoAddrFoldTable(unsigned RegOp);
const X86FoldTableEntry *lookupFoldTable(unsigned RegOp, unsigned OpNum);
}

static bool isGeneralRegisterMove(const llvm::MCInstrDesc &desc, const llvm::MCRegisterInfo &registers) {
    if (!desc.isMoveReg() || desc.getNumDefs() != 1 || desc.getNumOperands() != 2)
        return false;
    const int regClass = desc.operands()[0].RegClass;
    if (regClass < 0 || desc.operands()[1].RegClass != regClass)
        return false;
    const auto &group = registers.getRegClass(regClass);
    return registers.getRegClassName(&group) == std::string("GR") + std::to_string(group.getSizeInBits());
}

static void printMemoryFolds(const llvm::MCInstrInfo &instructions, const llvm::MCRegisterInfo &registers) {
    static_assert(LLVM_VERSION_MAJOR == 19);
    std::vector<llvm::X86FoldTableEntry> rows(instructions.getNumOpcodes());
    for (unsigned opcode = 0; opcode < rows.size(); ++opcode) {
        if (const auto *entry = llvm::lookupUnfoldTable(opcode)) {
            if (entry->DstOp >= rows.size())
                return;
            rows[opcode] = *entry;
        }
    }
    for (unsigned opcode = 0; opcode < rows.size(); ++opcode) {
        const auto &desc = instructions.get(opcode);
        if (desc.isPseudo())
            continue;
        // Intel permits remapping the address of two-address memory operations.
        // LLVM's unfold table omits those operations because unfolding separates the load and store.
        if (const auto *entry = llvm::lookupTwoAddrFoldTable(opcode)) {
            if (entry->DstOp >= rows.size())
                return;
            rows[entry->DstOp] = {entry->DstOp, opcode, llvm::TB_FOLDED_LOAD | llvm::TB_FOLDED_STORE};
        }
        // Intel also adds the stores for the ordinary general-purpose register copies.
        if (isGeneralRegisterMove(desc, registers)) {
            if (const auto *entry = llvm::lookupFoldTable(opcode, 0)) {
                if (entry->DstOp >= rows.size())
                    return;
                if (entry->Flags & llvm::TB_FOLDED_STORE)
                    rows[entry->DstOp] = {entry->DstOp, opcode, llvm::TB_FOLDED_STORE};
            }
        }
    }
    for (unsigned opcode = 0; opcode < rows.size(); ++opcode) {
        const auto &row = rows[opcode];
        if (row.DstOp)
            std::cout << instructions.getName(opcode).str() << ' ' << instructions.getName(row.DstOp).str()
                      << ' ' << (row.Flags & llvm::TB_INDEX_MASK) << ' ' << bool(row.Flags & llvm::TB_FOLDED_LOAD)
                      << ' ' << bool(row.Flags & llvm::TB_FOLDED_STORE) << '\n';
    }
}
#endif

static std::vector<uint8_t> registerWidths(const llvm::MCRegisterInfo &registers) {
    std::vector<uint8_t> widths(registers.getNumRegs());
    for (unsigned i = 0; i < registers.getNumRegClasses(); ++i) {
        const auto &group = registers.getRegClass(i);
        for (auto member : group)
            widths[member] = group.getSizeInBits() / 8;
    }
    return widths;
}

static void printRegisterAliases(const llvm::MCRegisterInfo &registers) {
    const auto widths = registerWidths(registers);
    for (unsigned reg = 1; reg < registers.getNumRegs(); ++reg) {
        std::set<unsigned> members;
        for (llvm::MCRegAliasIterator aliases(reg, &registers, true); aliases.isValid(); ++aliases)
            members.insert(*aliases);
        std::cout << reg << ' ' << static_cast<unsigned>(widths[reg]);
        for (unsigned member : members)
            std::cout << ' ' << member;
        std::cout << '\n';
    }
}

static void printMemoryOperands(const llvm::MCInstrInfo &instructions) {
    for (unsigned opcode = 0; opcode < instructions.getNumOpcodes(); ++opcode) {
        const auto &desc = instructions.get(opcode);
        // The low seven X86 TSFlags bits specify the encoding form. Form zero has no encoded address.
        if ((desc.TSFlags & 0x7f) == 0)
            continue;
        const auto name = instructions.getName(opcode);
        // LLVM marks the five address components of these two LEAs as unknown operands.
        if (name == "LEA64r" || name == "LEA64_32r") {
            std::cout << name.str() << " 1\n";
            continue;
        }
        unsigned consecutive = 0;
        for (unsigned i = 0; i < desc.getNumOperands(); ++i) {
            consecutive = desc.operands()[i].OperandType == llvm::MCOI::OPERAND_MEMORY ? consecutive + 1 : 0;
            if (consecutive == 5) {
                std::cout << name.str() << ' ' << i - 4 << '\n';
                break;
            }
        }
    }
}

static void printLiftTables(const llvm::MCRegisterInfo &registers, const llvm::MCInstrInfo &instructions) {
    const auto widths = registerWidths(registers);
    for (unsigned reg = 1; reg < registers.getNumRegs(); ++reg) {
        unsigned root = reg;
        for (llvm::MCRegAliasIterator aliases(reg, &registers, true); aliases.isValid(); ++aliases) {
            unsigned alias = *aliases;
            if (widths[alias] > widths[root] ||
                (widths[alias] && widths[alias] == widths[root] && alias < root))
                root = alias;
        }
        std::cout << "r " << reg << ' ' << root << '\n';
    }
    for (unsigned opcode = 0; opcode < instructions.getNumOpcodes(); ++opcode) {
        const auto &descriptor = instructions.get(opcode);
        auto uses = descriptor.implicit_uses();
        std::cout << "i " << instructions.getName(opcode).str() << ' ' << descriptor.getNumDefs() << ' ' << uses.size();
        for (auto reg : uses)
            std::cout << ' ' << reg;
        for (auto reg : descriptor.implicit_defs())
            std::cout << ' ' << reg;
        std::cout << '\n';
    }
}

enum class EncodingOutput { Fixed, Decoded, Length, Unlinked };

static bool writeEncoding(const llvm::MCInst &row, llvm::MCCodeEmitter &emitter,
                          const llvm::MCSubtargetInfo &subtarget, EncodingOutput output) {
    llvm::SmallVector<char, 16> bytes;
    llvm::SmallVector<llvm::MCFixup, 2> fixups;
    emitter.encodeInstruction(row, bytes, fixups, subtarget);
    if (output == EncodingOutput::Length) {
        std::cout << bytes.size() << '\n';
        return true;
    }
    if ((!fixups.empty() && output == EncodingOutput::Fixed) || (bytes.empty() && output != EncodingOutput::Unlinked))
        return false;
    if (bytes.empty())
        std::cout << '-';
    for (unsigned char byte : bytes)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(byte);
    std::cout << std::dec;
    for (const auto &fixup : fixups) {
        std::cout << ',' << fixup.getOffset() << ',' << fixup.getKind();
        if (output == EncodingOutput::Decoded) {
            int64_t value;
            if (!fixup.getValue()->evaluateAsAbsolute(value))
                return false;
            std::cout << ',' << value;
        }
    }
    std::cout << '\n';
    return true;
}

static int decode(llvm::MCDisassembler &decoder, const llvm::MCInstrInfo &instructions,
                  llvm::MCCodeEmitter &emitter, const llvm::MCSubtargetInfo &subtarget) {
    std::uint64_t origin;
    while (std::cin >> origin) {
        std::string hex, bytes;
        if (!(std::cin >> hex) || hex.size() % 2 || !llvm::tryGetFromHex(hex, bytes))
            return 1;
        auto remaining = llvm::arrayRefFromStringRef(bytes);
        while (!remaining.empty()) {
            llvm::MCInst row;
            std::uint64_t size = 0;
            if (decoder.getInstruction(row, size, remaining, origin, llvm::nulls()) != llvm::MCDisassembler::Success ||
                !size || size > remaining.size()) {
                std::cerr << "Cannot decode instruction at " << origin << '\n';
                return 1;
            }
            std::cout << origin << ' ' << size << ' ' << instructions.getName(row.getOpcode()).str()
                      << ' ' << row.getFlags() << ' ' << row.getNumOperands();
            for (const auto &operand : row) {
                if (operand.isReg())
                    std::cout << " r " << operand.getReg();
                else if (operand.isImm())
                    std::cout << " i " << operand.getImm();
                else
                    return 1;
            }
            std::cout << ' ';
            if (!writeEncoding(row, emitter, subtarget, EncodingOutput::Decoded))
                return 1;
            origin += size;
            remaining = remaining.drop_front(size);
        }
    }
    return std::cin.eof() ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "--version") {
        std::cout << LLVM_VERSION_STRING << '\n';
        return 0;
    }
    LLVMInitializeX86TargetInfo();
    LLVMInitializeX86TargetMC();
    std::string error;
    const std::string triple = "x86_64-pc-windows-msvc";
    const llvm::Target *target = llvm::TargetRegistry::lookupTarget(triple, error);
    if (!target) {
        std::cerr << error << '\n';
        return 1;
    }
    std::unique_ptr<llvm::MCRegisterInfo> registers(target->createMCRegInfo(triple));
    if (argc == 2 && std::string(argv[1]) == "--registers") {
        for (unsigned i = 1; i < registers->getNumRegs(); ++i)
            std::cout << i << ' ' << registers->getName(i) << '\n';
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--superregisters") {
        for (unsigned reg = 1; reg < registers->getNumRegs(); ++reg) {
            unsigned parent = reg;
            for (llvm::MCSuperRegIterator super(reg, registers.get()); super.isValid(); ++super)
                parent = *super;
            std::cout << reg << ' ' << registers->getName(reg) << ' ' << parent << '\n';
        }
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--register-aliases") {
        printRegisterAliases(*registers);
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--subregisters") {
        for (unsigned reg = 1; reg < registers->getNumRegs(); ++reg) {
            std::cout << reg;
            for (llvm::MCSubRegIterator sub(reg, registers.get(), true); sub.isValid(); ++sub)
                std::cout << ' ' << *sub;
            std::cout << '\n';
        }
        return 0;
    }
    llvm::MCTargetOptions options;
    std::unique_ptr<llvm::MCAsmInfo> assembly(target->createMCAsmInfo(*registers, triple, options));
    std::unique_ptr<llvm::MCInstrInfo> instructions(target->createMCInstrInfo());
    if (argc == 2 && std::string(argv[1]) == "--wide-register-opcodes") {
        for (unsigned i = 0; i < instructions->getNumOpcodes(); ++i) {
            for (const auto &operand : instructions->get(i).operands()) {
                if (operand.OperandType != llvm::MCOI::OPERAND_REGISTER || operand.RegClass < 0)
                    continue;
                unsigned bits = registers->getRegClass(operand.RegClass).getSizeInBits();
                if (bits == 128 || bits == 256 || bits == 512) {
                    std::cout << instructions->getName(i).str() << '\n';
                    break;
                }
            }
        }
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--memory-operands") {
        printMemoryOperands(*instructions);
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--memory-folds") {
#ifdef IBOT_LLVM19_X86_FOLD_TABLES
        printMemoryFolds(*instructions, *registers);
#endif
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--instruction-flags") {
        for (unsigned i = 0; i < instructions->getNumOpcodes(); ++i)
            std::cout << instructions->getName(i).str() << ' ' << instructions->get(i).getFlags() << '\n';
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--lift-tables") {
        printLiftTables(*registers, *instructions);
        return 0;
    }
    std::unique_ptr<llvm::MCSubtargetInfo> subtarget(target->createMCSubtargetInfo(triple, "x86-64", "+avx,+avx2,+fma"));
    llvm::MCContext context(llvm::Triple(triple), assembly.get(), registers.get(), subtarget.get());
    std::unique_ptr<llvm::MCCodeEmitter> emitter(target->createMCCodeEmitter(*instructions, context));
    if (argc == 2 && std::string(argv[1]) == "--decode") {
        LLVMInitializeX86Disassembler();
        std::unique_ptr<llvm::MCDisassembler> decoder(target->createMCDisassembler(*subtarget, context));
        return decoder ? decode(*decoder, *instructions, *emitter, *subtarget) : 1;
    }
    std::unordered_map<std::string, unsigned> opcodes;
    for (unsigned i = 0; i < instructions->getNumOpcodes(); ++i)
        opcodes.emplace(instructions->getName(i).str(), i);

    EncodingOutput output = EncodingOutput::Fixed;
    if (argc == 2 && std::string(argv[1]) == "--measure")
        output = EncodingOutput::Length;
    else if (argc == 2 && std::string(argv[1]) == "--unlinked")
        output = EncodingOutput::Unlinked;
    const bool symbolic = output != EncodingOutput::Fixed;
    const llvm::MCExpr *label = symbolic ? llvm::MCSymbolRefExpr::create(context.createTempSymbol(), context) : nullptr;
    std::string name;
    while (std::cin >> name) {
        unsigned count;
        if (!(std::cin >> count))
            return 1;
        auto found = opcodes.find(name);
        if (found == opcodes.end() || (!symbolic && instructions->get(found->second).isPseudo())) {
            std::cerr << "Unsupported fixed instruction " << name << '\n';
            return 1;
        }
        const auto &description = instructions->get(found->second);
        unsigned flags = 0;
        if (symbolic && !(std::cin >> flags))
            return 1;
        if (symbolic && description.isPseudo()) {
            for (unsigned i = 0; i < count; ++i) {
                char kind;
                std::int64_t value;
                if (!(std::cin >> kind >> value))
                    return 1;
            }
            std::cout << (output == EncodingOutput::Unlinked ? "-" : "0") << '\n';
            continue;
        }
        const unsigned explicitCount = description.getNumOperands();
        const auto implicitUses = description.implicit_uses();
        if (count != explicitCount && count != explicitCount + implicitUses.size()) {
            std::cerr << "Unsupported fixed instruction or operand count for " << name << '\n';
            return 1;
        }
        llvm::MCInst row;
        row.setOpcode(found->second);
        row.setFlags(flags);
        for (unsigned i = 0; i < count; ++i) {
            char kind;
            std::int64_t value;
            if (!(std::cin >> kind >> value))
                return 1;
            if (i >= explicitCount) {
                // Intel carries the implicit reads on generated MC records. LLVM encodes the explicit operands.
                if (kind != 'r' || value != implicitUses[i - explicitCount])
                    return 1;
                continue;
            }
            if (kind == 'r' && value >= 0 && static_cast<std::uint64_t>(value) < registers->getNumRegs())
                row.addOperand(llvm::MCOperand::createReg(value));
            else if (symbolic && kind == 's' && value == 0)
                row.addOperand(llvm::MCOperand::createExpr(label));
            else if (kind == 'i')
                row.addOperand(llvm::MCOperand::createImm(value));
            else
                return 1;
        }
        if (!writeEncoding(row, *emitter, *subtarget, output)) {
            std::cerr << "Cannot encode " << name << '\n';
            return 1;
        }
    }
    return std::cin.eof() ? 0 : 1;
}
