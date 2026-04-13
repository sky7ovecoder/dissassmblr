import sys
import io
import asyncio
import websockets
import json
import logging
from capstone import *
from keystone import *
from unicorn import *
from unicorn.x86_const import *
from unicorn.arm_const import *
from unicorn.mips_const import *
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')
# Настройка логирования
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger('assembler_disassembler_server')

# Конфигурация архитектур
ARCHITECTURES = {
    'x86_64': {
        'cs': (CS_ARCH_X86, CS_MODE_64),
        'ks': (KS_ARCH_X86, KS_MODE_64),
        'uc': (UC_ARCH_X86, UC_MODE_64),
        'regs': [
            UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
            UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
            UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
            UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
            UC_X86_REG_RIP, UC_X86_REG_EFLAGS
        ],
        'reg_names': [
            'rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
            'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
            'rip', 'eflags'
        ],
        'sp': UC_X86_REG_RSP
    },
    'arm': {
        'cs': (CS_ARCH_ARM, CS_MODE_ARM),
        'ks': (KS_ARCH_ARM, KS_MODE_ARM),
        'uc': (UC_ARCH_ARM, UC_MODE_ARM),
        'regs': [
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
            UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
            UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
            UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
            UC_ARM_REG_CPSR
        ],
        'reg_names': [
            'r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7',
            'r8', 'r9', 'r10', 'r11', 'r12', 'sp', 'lr', 'pc', 'cpsr'
        ],
        'sp': UC_ARM_REG_SP
    },
    'mips': {
        'cs': (CS_ARCH_MIPS, CS_MODE_MIPS32),
        'ks': (KS_ARCH_MIPS, KS_MODE_MIPS32),
        'uc': (UC_ARCH_MIPS, UC_MODE_MIPS32),
        'regs': [
            UC_MIPS_REG_0, UC_MIPS_REG_1, UC_MIPS_REG_2, UC_MIPS_REG_3,
            UC_MIPS_REG_4, UC_MIPS_REG_5, UC_MIPS_REG_6, UC_MIPS_REG_7,
            UC_MIPS_REG_8, UC_MIPS_REG_PC
        ],
        'reg_names': ['zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 'pc'],
        'sp': None # У MIPS специфичная работа со стеком
    }
}

class Emulator:
    def __init__(self, arch_name):
        self.arch_name = arch_name
        self.arch_cfg = ARCHITECTURES[arch_name]
        self.mu = Uc(*self.arch_cfg['uc'])
        
        # Базовая настройка памяти
        self.memory_base = 0x400000
        self.memory_size = 4 * 1024 * 1024  # 4 MB
        self.mu.mem_map(self.memory_base, self.memory_size)
        
        # Стек будет находиться в конце выделенной области памяти
        self.stack_base = self.memory_base + self.memory_size - 0x1000
        self.reset_registers()

    def reset_registers(self):
        for reg in self.arch_cfg['regs']:
            self.mu.reg_write(reg, 0)
        
        # Установка указателя стека, если он предусмотрен архитектурой
        sp_reg = self.arch_cfg.get('sp')
        if sp_reg:
            self.mu.reg_write(sp_reg, self.stack_base)

    def get_register_state(self):
        return {name: self.mu.reg_read(reg) for name, reg in zip(self.arch_cfg['reg_names'], self.arch_cfg['regs'])}

    def emulate_step(self, code_bytes, address):
        self.mu.mem_write(address, code_bytes)
        try:
            # Эмулируем ровно одну инструкцию
            self.mu.emu_start(address, address + len(code_bytes), count=1)
        except UcError as e:
            logger.error(f"Unicorn error: {e}")
            raise

# Глобальный словарь эмуляторов
emulators = {arch: Emulator(arch) for arch in ARCHITECTURES}

def detect_input_type(code):
    clean_code = code.strip()
    if all(c in '0123456789abcdefABCDEF \n\\x,' for c in clean_code):
        if '\\x' in clean_code or ',' in clean_code:
            return 'shellcode'
        return 'hex'
    return 'asm'

def disassemble_and_emulate(code_bytes, arch, emulation_enabled):
    md = Cs(*ARCHITECTURES[arch]['cs'])
    emulator = emulators[arch]
    disassembled = []
    
    if emulation_enabled:
        emulator.reset_registers()
        initial_state = emulator.get_register_state()
    else:
        initial_state = None

    current_addr = emulator.memory_base
    for i in md.disasm(code_bytes, current_addr):
        before_state = None
        after_state = None

        if emulation_enabled:
            before_state = emulator.get_register_state()
            try:
                emulator.emulate_step(bytes(i.bytes), i.address)
                after_state = emulator.get_register_state()
            except Exception as e:
                logger.error(f"Step emulation failed: {e}")
                # Мы не прерываем весь процесс, чтобы показать, где упало
                after_state = {"error": str(e)}

        disassembled.append({
            'address': f'0x{i.address:x}',
            'mnemonic': i.mnemonic,
            'op_str': i.op_str,
            'bytes': ' '.join([f'{b:02x}' for b in i.bytes]),
            'before': before_state,
            'after': after_state
        })
    
    return {
        'initial_state': initial_state,
        'instructions': disassembled
    }

async def process_client_message(websocket):
    async for message in websocket:
        try:
            data = json.loads(message)
            code = data.get('code', '')
            arch = data.get('architecture', 'x86_64')
            emulation_enabled = data.get('emulationEnabled', True)

            input_type = detect_input_type(code)
            
            # Конвертация ввода в байты
            if input_type == 'hex':
                raw_code = bytes.fromhex(code.replace('0x', '').replace(' ', '').replace('\n', ''))
            elif input_type == 'shellcode':
                clean = code.replace('\\x', '').replace('0x', '').replace(',', '').replace(' ', '').replace('\n', '')
                raw_code = bytes.fromhex(clean)
            else: # ASM
                ks = Ks(*ARCHITECTURES[arch]['ks'])
                encoding, _ = ks.asm(code)
                raw_code = bytes(encoding)

            result = disassemble_and_emulate(raw_code, arch, emulation_enabled)
            await websocket.send(json.dumps({"result": result}))

        except Exception as e:
            logger.error(f"Error: {e}")
            await websocket.send(json.dumps({"error": str(e)}))

async def main():
    async with websockets.serve(process_client_message, "localhost", 8765):
        logger.info("Server started on ws://localhost:8765")
        await asyncio.Future() # Запуск бесконечного ожидания

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass