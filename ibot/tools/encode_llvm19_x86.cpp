// Encode fixed x86-64 MC instructions using upstream LLVM's Windows target.
#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/MC/MCAsmInfo.h"
#include "llvm/MC/MCCodeEmitter.h"
#include "llvm/MC/MCContext.h"
#include "llvm/MC/MCFixup.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstrInfo.h"
#include "llvm/MC/MCRegisterInfo.h"
#include "llvm/MC/MCSubtargetInfo.h"
#include "llvm/MC/MCTargetOptions.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/TargetParser/Triple.h"

#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>

extern "C" void LLVMInitializeX86TargetInfo();
extern "C" void LLVMInitializeX86TargetMC();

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
    llvm::MCTargetOptions options;
    std::unique_ptr<llvm::MCAsmInfo> assembly(target->createMCAsmInfo(*registers, triple, options));
    std::unique_ptr<llvm::MCInstrInfo> instructions(target->createMCInstrInfo());
    std::unique_ptr<llvm::MCSubtargetInfo> subtarget(target->createMCSubtargetInfo(triple, "x86-64", "+avx,+avx2,+fma"));
    llvm::MCContext context(llvm::Triple(triple), assembly.get(), registers.get(), subtarget.get());
    std::unique_ptr<llvm::MCCodeEmitter> emitter(target->createMCCodeEmitter(*instructions, context));
    std::unordered_map<std::string, unsigned> opcodes;
    for (unsigned i = 0; i < instructions->getNumOpcodes(); ++i)
        opcodes.emplace(instructions->getName(i).str(), i);

    std::string name;
    while (std::cin >> name) {
        unsigned count;
        if (!(std::cin >> count))
            return 1;
        auto found = opcodes.find(name);
        if (found == opcodes.end() || instructions->get(found->second).isPseudo() ||
            instructions->get(found->second).getNumOperands() != count) {
            std::cerr << "Unsupported fixed instruction or operand count for " << name << '\n';
            return 1;
        }
        llvm::MCInst row;
        row.setOpcode(found->second);
        for (unsigned i = 0; i < count; ++i) {
            char kind;
            std::int64_t value;
            if (!(std::cin >> kind >> value))
                return 1;
            if (kind == 'r' && value >= 0 && static_cast<std::uint64_t>(value) < registers->getNumRegs())
                row.addOperand(llvm::MCOperand::createReg(value));
            else if (kind == 'i')
                row.addOperand(llvm::MCOperand::createImm(value));
            else
                return 1;
        }
        llvm::SmallVector<char, 16> bytes;
        llvm::SmallVector<llvm::MCFixup, 2> fixups;
        emitter->encodeInstruction(row, bytes, fixups, *subtarget);
        if (!fixups.empty() || bytes.empty()) {
            std::cerr << "Expected fixed instruction bytes for " << name << '\n';
            return 1;
        }
        for (unsigned char byte : bytes)
            std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(byte);
        std::cout << '\n';
    }
    return std::cin.eof() ? 0 : 1;
}
