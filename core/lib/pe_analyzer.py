#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
PE Binary Analyzer for ROP Library
Basic PE file analysis functionality
"""

import struct
import os
from typing import List, Dict, Any, Optional, Tuple, Set

from core.output_handler import print_info, print_success, print_error, print_warning
from core.lib.disassembler import Instruction, ROPGadgetFinder, x86Disassembler

_IMAGE_DIRECTORY_ENTRY_IMPORT = 1
_SUPPORTED_MACHINES = frozenset({0x014C, 0x8664})  # i386, AMD64

class PEHeader:
    """PE Header parser"""
    
    def __init__(self, data: bytes):
        if len(data) < 64:  # Minimum PE header size
            raise ValueError("Invalid PE header size")
        
        # Check DOS signature
        if data[0:2] != b'MZ':
            raise ValueError("Invalid DOS signature")
        
        # Parse DOS header
        self.e_magic = data[0:2]
        self.e_lfanew = struct.unpack('<I', data[60:64])[0]
        
        # Check if we have enough data for PE header
        if self.e_lfanew >= len(data) or self.e_lfanew < 0:
            raise ValueError("Invalid PE header offset")
        
        # Parse PE signature
        pe_offset = self.e_lfanew
        if data[pe_offset:pe_offset+4] != b'PE\x00\x00':
            raise ValueError("Invalid PE signature")
        
        # Parse COFF header
        coff_offset = pe_offset + 4
        self.machine = struct.unpack('<H', data[coff_offset:coff_offset+2])[0]
        self.number_of_sections = struct.unpack('<H', data[coff_offset+2:coff_offset+4])[0]
        self.time_date_stamp = struct.unpack('<I', data[coff_offset+4:coff_offset+8])[0]
        self.pointer_to_symbol_table = struct.unpack('<I', data[coff_offset+8:coff_offset+12])[0]
        self.number_of_symbols = struct.unpack('<I', data[coff_offset+12:coff_offset+16])[0]
        self.size_of_optional_header = struct.unpack('<H', data[coff_offset+16:coff_offset+18])[0]
        self.characteristics = struct.unpack('<H', data[coff_offset+18:coff_offset+20])[0]
        
        # Determine if 64-bit
        self.is_64bit = self.machine == 0x8664  # IMAGE_FILE_MACHINE_AMD64
        
        # Parse optional header
        opt_header_offset = coff_offset + 20
        if self.size_of_optional_header > 0:
            self.magic = struct.unpack('<H', data[opt_header_offset:opt_header_offset+2])[0]
            self.is_pe32_plus = self.magic == 0x20b  # PE32+
            
            if self.is_pe32_plus:
                # PE32+ optional header (AddressOfEntryPoint is RVA, 4 bytes)
                self.address_of_entry_point = struct.unpack(
                    "<I", data[opt_header_offset + 16 : opt_header_offset + 20]
                )[0]
                self.image_base = struct.unpack('<Q', data[opt_header_offset+24:opt_header_offset+32])[0]
                self.section_alignment = struct.unpack('<I', data[opt_header_offset+32:opt_header_offset+36])[0]
                self.file_alignment = struct.unpack('<I', data[opt_header_offset+36:opt_header_offset+40])[0]
            else:
                # PE32 header
                self.address_of_entry_point = struct.unpack('<I', data[opt_header_offset+16:opt_header_offset+20])[0]
                self.image_base = struct.unpack('<I', data[opt_header_offset+28:opt_header_offset+32])[0]
                self.section_alignment = struct.unpack('<I', data[opt_header_offset+32:opt_header_offset+36])[0]
                self.file_alignment = struct.unpack('<I', data[opt_header_offset+36:opt_header_offset+40])[0]

class PESection:
    """PE Section parser"""
    
    def __init__(self, data: bytes, offset: int):
        if offset + 40 > len(data):
            raise ValueError("Invalid section offset")
        
        # Parse section header
        self.name = data[offset:offset+8].rstrip(b'\x00').decode('ascii', errors='ignore')
        self.virtual_size = struct.unpack('<I', data[offset+8:offset+12])[0]
        self.virtual_address = struct.unpack('<I', data[offset+12:offset+16])[0]
        self.size_of_raw_data = struct.unpack('<I', data[offset+16:offset+20])[0]
        self.pointer_to_raw_data = struct.unpack('<I', data[offset+20:offset+24])[0]
        self.pointer_to_relocations = struct.unpack('<I', data[offset+24:offset+28])[0]
        self.pointer_to_linenumbers = struct.unpack('<I', data[offset+28:offset+32])[0]
        self.number_of_relocations = struct.unpack('<H', data[offset+32:offset+34])[0]
        self.number_of_linenumbers = struct.unpack('<H', data[offset+34:offset+36])[0]
        self.characteristics = struct.unpack('<I', data[offset+36:offset+40])[0]
        
        # Determine section type
        self.is_executable = bool(self.characteristics & 0x20000000)  # IMAGE_SCN_MEM_EXECUTE
        self.is_readable = bool(self.characteristics & 0x40000000)    # IMAGE_SCN_MEM_READ
        self.is_writable = bool(self.characteristics & 0x80000000)    # IMAGE_SCN_MEM_WRITE

class PEAnalyzer:
    """PE Binary Analyzer"""

    @staticmethod
    def _load_file(file_path: str) -> Optional[Tuple[bytes, PEHeader, List[PESection]]]:
        if not os.path.exists(file_path):
            print_error(f"File not found: {file_path}")
            return None
        with open(file_path, "rb") as f:
            data = f.read()
        if len(data) < 64:
            print_error("File too small to be a valid PE")
            return None
        try:
            pe_header = PEHeader(data)
        except ValueError as exc:
            print_error(f"Invalid PE header: {exc}")
            return None
        sections: List[PESection] = []
        section_offset = pe_header.e_lfanew + 4 + 20 + pe_header.size_of_optional_header
        for i in range(pe_header.number_of_sections):
            try:
                sections.append(PESection(data, section_offset + (i * 40)))
            except Exception as exc:
                print_warning(f"Failed to parse section {i}: {exc}")
        return data, pe_header, sections

    @staticmethod
    def _rva_to_offset(sections: List[PESection], rva: int) -> Optional[int]:
        for section in sections:
            span = max(section.virtual_size, section.size_of_raw_data)
            if section.virtual_address <= rva < section.virtual_address + span:
                return section.pointer_to_raw_data + (rva - section.virtual_address)
        return None

    @staticmethod
    def _read_cstring(data: bytes, offset: int) -> str:
        if offset is None or offset < 0 or offset >= len(data):
            return ""
        end = data.find(b"\x00", offset)
        if end < 0:
            end = len(data)
        return data[offset:end].decode("ascii", errors="replace")

    @staticmethod
    def _data_directory(
        data: bytes, pe_header: PEHeader, index: int
    ) -> Tuple[int, int]:
        coff_offset = pe_header.e_lfanew + 4
        opt_offset = coff_offset + 20
        dd_base = opt_offset + (0x70 if pe_header.is_pe32_plus else 0x60)
        entry = dd_base + (index * 8)
        if entry + 8 > len(data):
            return 0, 0
        rva = struct.unpack("<I", data[entry : entry + 4])[0]
        size = struct.unpack("<I", data[entry + 4 : entry + 8])[0]
        return rva, size

    @staticmethod
    def _gadget_to_result(gadget: Dict[str, Any]) -> Dict[str, Any]:
        instruction_strs = [str(inst) for inst in gadget["instructions"]]
        return {
            "address": gadget["address"],
            "instruction": " ; ".join(
                f"{inst.mnemonic} {' '.join(inst.operands)}".strip()
                for inst in gadget["instructions"]
            ),
            "instructions": instruction_strs,
            "length": gadget["length"],
            "stack_operations": gadget["stack_operations"],
            "registers": gadget["registers"],
            "type": gadget["type"],
        }

    @staticmethod
    def _capstone_ret_gadgets(
        section_data: bytes,
        base_va: int,
        is_64bit: bool,
        max_length: int,
        max_gadgets: int,
        seen: Set[int],
        out: List[Dict[str, Any]],
    ) -> None:
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        except ImportError:
            return

        mode = CS_MODE_64 if is_64bit else CS_MODE_32
        md = Cs(CS_ARCH_X86, mode)
        md.detail = False

        for i, byte in enumerate(section_data):
            if byte != 0xC3:
                continue
            for span in range(1, max_length + 1):
                if len(out) >= max_gadgets:
                    return
                start = i - span + 1
                if start < 0:
                    break
                chunk = section_data[start : i + 1]
                addr = base_va + start
                insns = list(md.disasm(chunk, addr))
                if not insns or insns[-1].mnemonic != "ret":
                    continue
                if sum(ins.size for ins in insns) != len(chunk):
                    continue
                if addr in seen:
                    continue
                seen.add(addr)
                instructions = [
                    Instruction(
                        ins.address,
                        bytes(ins.bytes),
                        ins.mnemonic,
                        [op.strip() for op in ins.op_str.split(",") if op.strip()],
                    )
                    for ins in insns
                ]
                gadget = ROPGadgetFinder(x86Disassembler(is_64bit))._analyze_gadget(
                    instructions
                )
                if gadget:
                    out.append(PEAnalyzer._gadget_to_result(gadget))

    @staticmethod
    def _linear_gadgets(
        section_data: bytes,
        base_va: int,
        is_64bit: bool,
        max_length: int,
        max_gadgets: int,
        seen: Set[int],
        out: List[Dict[str, Any]],
    ) -> None:
        disasm = x86Disassembler(is_64bit)
        finder = ROPGadgetFinder(disasm)
        instructions = disasm.disassemble(section_data, base_va)
        for gadget in finder.find_gadgets(instructions, max_length=max_length):
            if len(out) >= max_gadgets:
                return
            addr = gadget["address"]
            if addr in seen:
                continue
            seen.add(addr)
            out.append(PEAnalyzer._gadget_to_result(gadget))
    
    @staticmethod
    def analyze(file_path: str) -> Dict[str, Any]:
        """
        Analyze a PE file and return analysis results
        
        Args:
            file_path: Path to the PE file
            
        Returns:
            Dict containing analysis results
        """
        try:
            loaded = PEAnalyzer._load_file(file_path)
            if not loaded:
                return None
            data, pe_header, sections = loaded
            
            # Analyze sections
            executable_sections = [s for s in sections if s.is_executable]
            writable_sections = [s for s in sections if s.is_writable]
            
            # Look for common sections
            text_section = next((s for s in sections if s.name == '.text'), None)
            data_section = next((s for s in sections if s.name == '.data'), None)
            rdata_section = next((s for s in sections if s.name == '.rdata'), None)
            
            # Build analysis result
            analysis = {
                'file_path': file_path,
                'file_size': len(data),
                'is_64bit': pe_header.is_64bit,
                'machine_type': pe_header.machine,
                'entry_point': pe_header.address_of_entry_point,
                'image_base': pe_header.image_base,
                'characteristics': pe_header.characteristics,
                'sections': {
                    'total': len(sections),
                    'executable': len(executable_sections),
                    'writable': len(writable_sections),
                    'list': [
                        {
                            'name': s.name,
                            'virtual_address': s.virtual_address,
                            'virtual_size': s.virtual_size,
                            'raw_size': s.size_of_raw_data,
                            'is_executable': s.is_executable,
                            'is_readable': s.is_readable,
                            'is_writable': s.is_writable,
                            'characteristics': s.characteristics
                        } for s in sections
                    ]
                },
                'special_sections': {
                    'text': {
                        'name': text_section.name if text_section else None,
                        'address': text_section.virtual_address if text_section else None,
                        'size': text_section.virtual_size if text_section else None
                    } if text_section else None,
                    'data': {
                        'name': data_section.name if data_section else None,
                        'address': data_section.virtual_address if data_section else None,
                        'size': data_section.virtual_size if data_section else None
                    } if data_section else None,
                    'rdata': {
                        'name': rdata_section.name if rdata_section else None,
                        'address': rdata_section.virtual_address if rdata_section else None,
                        'size': rdata_section.virtual_size if rdata_section else None
                    } if rdata_section else None
                }
            }
            
            print_success(f"PE analysis completed for {file_path}")
            print_info(f"Architecture: {'64-bit' if pe_header.is_64bit else '32-bit'}")
            print_info(f"Sections: {len(sections)} total, {len(executable_sections)} executable")
            ep_rva = pe_header.address_of_entry_point
            ep_va = pe_header.image_base + ep_rva
            print_info(f"Entry point RVA: 0x{ep_rva:x}  (VA 0x{ep_va:x})")
            
            return analysis
            
        except Exception as e:
            print_error(f"PE analysis failed: {e}")
            return None
    
    @staticmethod
    def find_gadgets(
        file_path: str,
        max_gadgets: int = 100,
        max_length: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Find ROP gadgets in executable PE sections (Capstone ret-scan when available,
        plus a linear pass with the built-in x86 disassembler).
        """
        loaded = PEAnalyzer._load_file(file_path)
        if not loaded:
            return []
        data, pe_header, sections = loaded

        if pe_header.machine not in _SUPPORTED_MACHINES:
            print_warning(
                f"Unsupported PE machine type 0x{pe_header.machine:x} for ROP scan"
            )
            return []

        is_64bit = pe_header.is_64bit
        image_base = pe_header.image_base
        gadgets: List[Dict[str, Any]] = []
        seen: Set[int] = set()

        exec_sections = [s for s in sections if s.is_executable and s.size_of_raw_data]
        if not exec_sections:
            print_warning("No executable sections found in PE")
            return []

        print_info(
            f"Scanning {len(exec_sections)} executable section(s) for ROP gadgets "
            f"({'x64' if is_64bit else 'x86'})"
        )

        for section in exec_sections:
            if len(gadgets) >= max_gadgets:
                break
            start = section.pointer_to_raw_data
            end = start + section.size_of_raw_data
            if end > len(data) or start < 0:
                continue
            section_data = data[start:end]
            base_va = image_base + section.virtual_address

            PEAnalyzer._capstone_ret_gadgets(
                section_data,
                base_va,
                is_64bit,
                max_length,
                max_gadgets,
                seen,
                gadgets,
            )
            if len(gadgets) < max_gadgets:
                PEAnalyzer._linear_gadgets(
                    section_data,
                    base_va,
                    is_64bit,
                    max_length,
                    max_gadgets,
                    seen,
                    gadgets,
                )

        print_success(f"Found {len(gadgets)} ROP gadget(s) in {file_path}")
        return gadgets[:max_gadgets]

    @staticmethod
    def find_imports(file_path: str) -> Dict[str, List[str]]:
        """
        Parse the PE import directory (IMAGE_DIRECTORY_ENTRY_IMPORT).
        """
        loaded = PEAnalyzer._load_file(file_path)
        if not loaded:
            return {}
        data, pe_header, sections = loaded

        import_rva, import_size = PEAnalyzer._data_directory(
            data, pe_header, _IMAGE_DIRECTORY_ENTRY_IMPORT
        )
        if not import_rva:
            print_info(f"No import table in {file_path}")
            return {}

        offset = PEAnalyzer._rva_to_offset(sections, import_rva)
        if offset is None:
            print_warning("Import directory RVA is not mapped in any section")
            return {}

        is_64bit = pe_header.is_64bit
        thunk_size = 8 if is_64bit else 4
        ordinal_flag = 1 << (63 if is_64bit else 31)
        imports: Dict[str, List[str]] = {}
        desc_size = 20

        while offset + desc_size <= len(data):
            (
                original_first_thunk,
                _time_date_stamp,
                _forwarder_chain,
                name_rva,
                first_thunk,
            ) = struct.unpack("<IIIII", data[offset : offset + desc_size])

            if (
                original_first_thunk == 0
                and name_rva == 0
                and first_thunk == 0
            ):
                break

            name_off = PEAnalyzer._rva_to_offset(sections, name_rva)
            dll_name = PEAnalyzer._read_cstring(data, name_off)
            if not dll_name:
                offset += desc_size
                continue

            thunk_rva = original_first_thunk or first_thunk
            if not thunk_rva:
                offset += desc_size
                continue

            thunk_off = PEAnalyzer._rva_to_offset(sections, thunk_rva)
            if thunk_off is None:
                offset += desc_size
                continue

            functions: List[str] = []
            idx = 0
            while thunk_off + thunk_size <= len(data):
                if is_64bit:
                    entry = struct.unpack("<Q", data[thunk_off : thunk_off + 8])[0]
                else:
                    entry = struct.unpack("<I", data[thunk_off : thunk_off + 4])[0]
                if entry == 0:
                    break
                if entry & ordinal_flag:
                    ordinal = entry & 0xFFFF
                    functions.append(f"#{ordinal}")
                else:
                    hint_name_off = PEAnalyzer._rva_to_offset(sections, entry)
                    if hint_name_off is not None and hint_name_off + 2 < len(data):
                        func_name = PEAnalyzer._read_cstring(data, hint_name_off + 2)
                        if func_name:
                            functions.append(func_name)
                thunk_off += thunk_size
                idx += 1
                if idx > 65535:
                    break

            if functions:
                key = dll_name.lower()
                imports.setdefault(key, []).extend(functions)

            offset += desc_size
            if import_size and offset - PEAnalyzer._rva_to_offset(sections, import_rva) >= import_size:
                break

        total = sum(len(v) for v in imports.values())
        print_success(
            f"Resolved {total} import(s) from {len(imports)} DLL(s) in {file_path}"
        )
        return imports
