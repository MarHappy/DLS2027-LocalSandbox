#pragma once
// MachORebind.hpp
// Non-Jailbroken iOS W^X Compliant Mach-O __DATA / __DATA_CONST / __AUTH_CONST
// PLT/GOT Symbol Rebinding Engine (arm64 / 16KB page safe).

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach/vm_page_size.h>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

namespace sandbox::hook {

struct RebindEntry {
    const char* name;
    void* replacement;
    void** replaced;
};

namespace detail {

inline std::mutex& RebindMutex() {
    static std::mutex s_mtx;
    return s_mtx;
}

inline std::vector<RebindEntry>& GlobalRebindEntries() {
    static std::vector<RebindEntry> s_entries;
    return s_entries;
}

inline void RebindSectionPointers(const struct segment_command_64* seg,
                                  const struct section_64* sec,
                                  intptr_t slide,
                                  const struct nlist_64* symtab,
                                  const char* strtab,
                                  const uint32_t* indirect_symtab,
                                  const std::vector<RebindEntry>& entries) {
    const uint8_t sec_type = sec->flags & SECTION_TYPE;
    if (sec_type != S_LAZY_SYMBOL_POINTERS && sec_type != S_NON_LAZY_SYMBOL_POINTERS) {
        return;
    }

    const uint32_t indirect_offset = sec->reserved1;
    auto** symbol_pointers = reinterpret_cast<void**>(static_cast<uintptr_t>(slide) + sec->addr);
    const size_t pointer_count = static_cast<size_t>(sec->size / sizeof(void*));
    const bool requires_cow_protect =
        (std::strcmp(seg->segname, "__DATA_CONST") == 0 ||
         std::strcmp(seg->segname, "__AUTH_CONST") == 0);

    const uintptr_t page_mask = ~(static_cast<uintptr_t>(vm_page_size) - 1ULL);

    for (size_t i = 0; i < pointer_count; ++i) {
        const uint32_t sym_idx = indirect_symtab[indirect_offset + i];
        if (sym_idx == INDIRECT_SYMBOL_ABS ||
            sym_idx == INDIRECT_SYMBOL_LOCAL ||
            sym_idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
            continue;
        }

        const uint32_t str_idx = symtab[sym_idx].n_un.n_strx;
        const char* sym_name = strtab + str_idx;
        // Mach-O C ABI prefixes symbol names with '_'
        if (sym_name[0] != '_' || sym_name[1] == '\0') {
            continue;
        }

        for (const auto& entry : entries) {
            if (std::strcmp(&sym_name[1], entry.name) == 0) {
                void* current_ptr = symbol_pointers[i];
                if (entry.replaced != nullptr && *entry.replaced == nullptr &&
                    current_ptr != nullptr && current_ptr != entry.replacement) {
                    *entry.replaced = current_ptr;
                }

                if (current_ptr == entry.replacement) {
                    break;
                }

                const uintptr_t slot_addr = reinterpret_cast<uintptr_t>(&symbol_pointers[i]);
                const uintptr_t page_start = slot_addr & page_mask;

                if (requires_cow_protect) {
                    kern_return_t kr = vm_protect(
                        mach_task_self(),
                        static_cast<vm_address_t>(page_start),
                        static_cast<vm_size_t>(vm_page_size),
                        FALSE,
                        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                    if (kr != KERN_SUCCESS) {
                        break;
                    }
                }

                symbol_pointers[i] = entry.replacement;

                if (requires_cow_protect) {
                    vm_protect(
                        mach_task_self(),
                        static_cast<vm_address_t>(page_start),
                        static_cast<vm_size_t>(vm_page_size),
                        FALSE,
                        VM_PROT_READ);
                }
                break;
            }
        }
    }
}

inline void RebindSingleImage(const struct mach_header* mh,
                              intptr_t slide,
                              const std::vector<RebindEntry>& entries) {
    if (mh == nullptr || mh->magic != MH_MAGIC_64 || entries.empty()) {
        return;
    }

    // Skip our own companion dylib image so internal loopback sockets & file operations never self-hook
    Dl_info self_info{};
    if (dladdr(reinterpret_cast<const void*>(&RebindSingleImage), &self_info) != 0) {
        if (self_info.dli_fbase == reinterpret_cast<const void*>(mh)) {
            return;
        }
    }

    const auto* header = reinterpret_cast<const struct mach_header_64*>(mh);
    const struct segment_command_64* linkedit_seg = nullptr;
    const struct symtab_command* symtab_cmd = nullptr;
    const struct dysymtab_command* dysymtab_cmd = nullptr;

    uintptr_t cmd_ptr = reinterpret_cast<uintptr_t>(header) + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(cmd_ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (std::strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit_seg = seg;
            }
        } else if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = reinterpret_cast<const struct symtab_command*>(lc);
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = reinterpret_cast<const struct dysymtab_command*>(lc);
        }
        cmd_ptr += lc->cmdsize;
    }

    if (linkedit_seg == nullptr || symtab_cmd == nullptr || dysymtab_cmd == nullptr ||
        dysymtab_cmd->nindirectsyms == 0) {
        return;
    }

    const uintptr_t linkedit_base =
        static_cast<uintptr_t>(slide) + linkedit_seg->vmaddr - linkedit_seg->fileoff;
    const auto* symtab =
        reinterpret_cast<const struct nlist_64*>(linkedit_base + symtab_cmd->symoff);
    const char* strtab =
        reinterpret_cast<const char*>(linkedit_base + symtab_cmd->stroff);
    const auto* indirect_symtab =
        reinterpret_cast<const uint32_t*>(linkedit_base + dysymtab_cmd->indirectsymoff);

    cmd_ptr = reinterpret_cast<uintptr_t>(header) + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(cmd_ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (std::strcmp(seg->segname, SEG_DATA) == 0 ||
                std::strcmp(seg->segname, "__DATA_CONST") == 0 ||
                std::strcmp(seg->segname, "__AUTH_CONST") == 0) {
                const auto* sections = reinterpret_cast<const struct section_64*>(
                    reinterpret_cast<uintptr_t>(seg) + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; ++j) {
                    RebindSectionPointers(seg, &sections[j], slide, symtab, strtab,
                                          indirect_symtab, entries);
                }
            }
        }
        cmd_ptr += lc->cmdsize;
    }
}

inline void DyldImageAddedCallback(const struct mach_header* mh, intptr_t slide) {
    std::vector<RebindEntry> snapshot;
    {
        std::lock_guard<std::mutex> lk(RebindMutex());
        snapshot = GlobalRebindEntries();
    }
    RebindSingleImage(mh, slide, snapshot);
}

} // namespace detail

inline void InstallRebindings(const std::vector<RebindEntry>& entries) {
    if (entries.empty()) return;

    bool should_register_callback = false;
    {
        std::lock_guard<std::mutex> lk(detail::RebindMutex());
        auto& global = detail::GlobalRebindEntries();
        should_register_callback = global.empty();
        global.insert(global.end(), entries.begin(), entries.end());
    }

    if (should_register_callback) {
        // _dyld_register_func_for_add_image immediately invokes the callback for all already-loaded images
        _dyld_register_func_for_add_image(&detail::DyldImageAddedCallback);
    } else {
        const uint32_t img_count = _dyld_image_count();
        for (uint32_t i = 0; i < img_count; ++i) {
            detail::RebindSingleImage(_dyld_get_image_header(i),
                                      _dyld_get_image_vmaddr_slide(i),
                                      entries);
        }
    }
}

} // namespace sandbox::hook
