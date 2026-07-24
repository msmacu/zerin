#include "pe_loader.h"
#include <string.h>

typedef int (*entry_fn_t)(void);

static int apply_relocations(unsigned char *base, IMAGE_NT_HEADERS *nt, ptrdiff_t delta) {
    IMAGE_DATA_DIRECTORY *reloc_dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir->VirtualAddress == 0 || reloc_dir->Size == 0)
        return 0;

    IMAGE_BASE_RELOCATION *reloc = (IMAGE_BASE_RELOCATION *)(base + reloc_dir->VirtualAddress);
    IMAGE_BASE_RELOCATION *reloc_end = (IMAGE_BASE_RELOCATION *)((unsigned char *)reloc + reloc_dir->Size);

    while (reloc < reloc_end && reloc->SizeOfBlock > 0) {
        DWORD count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD *entries = (WORD *)(reloc + 1);
        unsigned char *page = base + reloc->VirtualAddress;

        for (DWORD i = 0; i < count; i++) {
            WORD type = entries[i] >> 12;
            WORD offset = entries[i] & 0x0FFF;
            if (type == IMAGE_REL_BASED_DIR64) {
                *(ULONGLONG *)(page + offset) += (ULONGLONG)delta;
            } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                *(DWORD *)(page + offset) += (DWORD)delta;
            }
        }
        reloc = (IMAGE_BASE_RELOCATION *)((unsigned char *)reloc + reloc->SizeOfBlock);
    }
    return 0;
}

static int resolve_imports(unsigned char *base, IMAGE_NT_HEADERS *nt) {
    IMAGE_DATA_DIRECTORY *import_dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (import_dir->VirtualAddress == 0)
        return 0;

    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + import_dir->VirtualAddress);
    while (desc->Name) {
        const char *dll_name = (const char *)(base + desc->Name);
        HMODULE dll = LoadLibraryA(dll_name);
        if (!dll) return -1;

        IMAGE_THUNK_DATA *orig = desc->OriginalFirstThunk
            ? (IMAGE_THUNK_DATA *)(base + desc->OriginalFirstThunk)
            : (IMAGE_THUNK_DATA *)(base + desc->FirstThunk);
        IMAGE_THUNK_DATA *thunk = (IMAGE_THUNK_DATA *)(base + desc->FirstThunk);

        while (orig->u1.AddressOfData) {
            FARPROC func;
            if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) {
                func = GetProcAddress(dll, (LPCSTR)IMAGE_ORDINAL(orig->u1.Ordinal));
            } else {
                IMAGE_IMPORT_BY_NAME *name = (IMAGE_IMPORT_BY_NAME *)(base + orig->u1.AddressOfData);
                func = GetProcAddress(dll, (LPCSTR)name->Name);
            }
            if (!func) return -1;
            thunk->u1.Function = (ULONGLONG)func;
            orig++;
            thunk++;
        }
        desc++;
    }
    return 0;
}

int pe_load_and_execute(const unsigned char *pe_data, size_t pe_size) {
    if (pe_size < sizeof(IMAGE_DOS_HEADER)) return -1;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe_data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -1;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe_data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;

    SIZE_T image_size = nt->OptionalHeader.SizeOfImage;

    // Allocate at preferred base, fallback to any address
    unsigned char *base = (unsigned char *)VirtualAlloc(
        (LPVOID)nt->OptionalHeader.ImageBase, image_size,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) {
        base = (unsigned char *)VirtualAlloc(
            NULL, image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!base) return -1;

    // Copy headers
    memcpy(base, pe_data, nt->OptionalHeader.SizeOfHeaders);

    // Map sections
    IMAGE_SECTION_HEADER *sections = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sections[i].SizeOfRawData > 0) {
            memcpy(base + sections[i].VirtualAddress,
                   pe_data + sections[i].PointerToRawData,
                   sections[i].SizeOfRawData);
        }
    }

    // Fix NT headers pointer to mapped image
    IMAGE_NT_HEADERS *mapped_nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);

    // Apply relocations
    ptrdiff_t delta = (ptrdiff_t)(base - (unsigned char *)nt->OptionalHeader.ImageBase);
    if (delta != 0) {
        if (apply_relocations(base, mapped_nt, delta) != 0) {
            VirtualFree(base, 0, MEM_RELEASE);
            return -1;
        }
    }

    // Resolve imports
    if (resolve_imports(base, mapped_nt) != 0) {
        VirtualFree(base, 0, MEM_RELEASE);
        return -1;
    }

    // Set section permissions
    for (WORD i = 0; i < mapped_nt->FileHeader.NumberOfSections; i++) {
        DWORD protect = PAGE_READONLY;
        DWORD chars = sections[i].Characteristics;
        if ((chars & IMAGE_SCN_MEM_EXECUTE) && (chars & IMAGE_SCN_MEM_WRITE))
            protect = PAGE_EXECUTE_READWRITE;
        else if (chars & IMAGE_SCN_MEM_EXECUTE)
            protect = PAGE_EXECUTE_READ;
        else if (chars & IMAGE_SCN_MEM_WRITE)
            protect = PAGE_READWRITE;

        DWORD old;
        VirtualProtect(base + sections[i].VirtualAddress,
                       sections[i].Misc.VirtualSize, protect, &old);
    }

    // Call entry point
    entry_fn_t entry = (entry_fn_t)(base + mapped_nt->OptionalHeader.AddressOfEntryPoint);
    entry();

    return 0;
}
