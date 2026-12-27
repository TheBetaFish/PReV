/*
 * Mach-O on-disk format, limited to what the loader needs.
 * Written from the published file format; contains no Apple source.
 */
#ifndef PREV_MACHO_H
#define PREV_MACHO_H
#include <stdint.h>

#define FAT_MAGIC_BE		0xcafebabeu
#define FAT_MAGIC64_BE		0xcafebabfu
#define MH_MAGIC_64		0xfeedfacfu
#define MH_MAGIC_32		0xfeedfaceu
#define CPU_X86_64		0x01000007u
#define CPU_ARM64		0x0100000cu

#define MH_EXECUTE		2
#define MH_DYLIB		6
#define MH_BUNDLE		8
#define MH_TWOLEVEL	0x80
#define MH_PIE			0x200000

#define LC_REQ_DYLD		0x80000000u
#define LC_SEGMENT_64		0x19
#define LC_SYMTAB		0x2
#define LC_DYSYMTAB		0xb
#define LC_UNIXTHREAD		0x5
#define LC_LOAD_DYLIB		0xc
#define LC_ID_DYLIB		0xd
#define LC_LOAD_WEAK_DYLIB	(0x18 | LC_REQ_DYLD)
#define LC_RPATH		(0x1c | LC_REQ_DYLD)
#define LC_REEXPORT_DYLIB	(0x1f | LC_REQ_DYLD)
#define LC_LAZY_LOAD_DYLIB	0x20
#define LC_DYLD_INFO		0x22
#define LC_DYLD_INFO_ONLY	(0x22 | LC_REQ_DYLD)
#define LC_LOAD_UPWARD_DYLIB	(0x23 | LC_REQ_DYLD)
#define LC_MAIN			(0x28 | LC_REQ_DYLD)
#define LC_DYLD_EXPORTS_TRIE	(0x33 | LC_REQ_DYLD)
#define LC_DYLD_CHAINED_FIXUPS	(0x34 | LC_REQ_DYLD)

#define SG_READ_ONLY		0x10

#define SECTION_TYPE		0xff
#define S_NON_LAZY_SYMBOL_POINTERS	0x6
#define S_LAZY_SYMBOL_POINTERS	0x7
#define S_MOD_INIT_FUNC_POINTERS	0x9
#define S_THREAD_LOCAL_REGULAR	0x11
#define S_THREAD_LOCAL_ZEROFILL	0x12
#define S_THREAD_LOCAL_VARIABLES	0x13
#define S_INIT_FUNC_OFFSETS	0x16

struct mach_header_64 {
	uint32_t magic, cputype, cpusubtype, filetype;
	uint32_t ncmds, sizeofcmds, flags, reserved;
};
struct load_command { uint32_t cmd, cmdsize; };
struct segment_command_64 {
	uint32_t cmd, cmdsize;
	char segname[16];
	uint64_t vmaddr, vmsize, fileoff, filesize;
	uint32_t maxprot, initprot, nsects, flags;
};
struct section_64 {
	char sectname[16], segname[16];
	uint64_t addr, size;
	uint32_t offset, align, reloff, nreloc, flags;
	uint32_t reserved1, reserved2, reserved3;
};
struct symtab_command { uint32_t cmd, cmdsize, symoff, nsyms, stroff, strsize; };
struct dysymtab_command {
	uint32_t cmd, cmdsize, unused[12];
	uint32_t indirectsymoff, nindirectsyms, extreloff, nextrel, locreloff, nlocrel;
};
#define N_WEAK_REF	0x40
struct nlist_64 { uint32_t strx; uint8_t type, sect; uint16_t desc; uint64_t value; };
#define N_STAB	0xe0
#define N_TYPE	0x0e
#define N_SECT	0x0e
struct dylib_command {
	uint32_t cmd, cmdsize, name_off, timestamp, cur_version, compat_version;
};
struct rpath_command { uint32_t cmd, cmdsize, path_off; };
struct linkedit_data_command { uint32_t cmd, cmdsize, dataoff, datasize; };
struct thread_command { uint32_t cmd, cmdsize, flavor, count; uint64_t reg[21]; };
#define x86_THREAD_STATE64	4
struct entry_point_command { uint32_t cmd, cmdsize; uint64_t entryoff, stacksize; };
struct dyld_info_command {
	uint32_t cmd, cmdsize;
	uint32_t rebase_off, rebase_size, bind_off, bind_size;
	uint32_t weak_bind_off, weak_bind_size, lazy_bind_off, lazy_bind_size;
	uint32_t export_off, export_size;
};

struct chained_header {
	uint32_t version, starts_offset, imports_offset, symbols_offset;
	uint32_t imports_count, imports_format, symbols_format;
};
/* followed by uint16_t page_start[page_count] at byte 22 */
#define CHAINED_SEG_FIXED	22
#define CHAINED_PTR_64		2
#define CHAINED_PTR_64_OFFSET	6
#define CHAINED_START_NONE	0xffff

#define EXPORT_KIND_MASK	0x03
#define EXPORT_KIND_ABSOLUTE	0x02
#define EXPORT_REEXPORT		0x08
#define EXPORT_STUB_RESOLVER	0x10
#endif
