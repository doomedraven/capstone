/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: Instruction encoding formats exposed in detail structs for
 * PowerPC (cs_ppc.format), LoongArch (cs_loongarch.format),
 * SystemZ (cs_systemz.format), Sparc (cs_sparc.format), and Xtensa (cs_xtensa.format).
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void show_format(const char *label, cs_arch arch, cs_mode mode,
			const uint8_t *code, size_t size)
{
	if (!cs_support(arch))
		return;

	csh handle = 0;
	if (cs_open(arch, mode, &handle) != CS_ERR_OK)
		return;

	cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, size, 0x1000, 0, &insn);
	printf("=== %s ===\n", label);
	for (size_t i = 0; i < count; i++) {
		unsigned int fmt = 0;
		switch (arch) {
		case CS_ARCH_PPC:
			fmt = (unsigned int)insn[i].detail->ppc.format;
			break;
		case CS_ARCH_LOONGARCH:
			fmt = (unsigned int)insn[i].detail->loongarch.format;
			break;
		case CS_ARCH_SYSTEMZ:
			fmt = (unsigned int)insn[i].detail->systemz.format;
			break;
		case CS_ARCH_SPARC:
			fmt = (unsigned int)insn[i].detail->sparc.format;
			break;
		case CS_ARCH_XTENSA:
			fmt = (unsigned int)insn[i].detail->xtensa.format;
			break;
		default:
			break;
		}
		printf("  0x%" PRIx64 ": %-24s | format enum = %u\n",
		       insn[i].address, insn[i].mnemonic, fmt);
	}
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
}

int main(void)
{
	if (cs_support(CS_SUPPORT_DIET)) {
		printf("Non-diet build required for instruction details.\n");
		return EXIT_SUCCESS;
	}

	static const uint8_t ppc_code[] = { 0x7c, 0x43, 0x20, 0x14,
					    0x40, 0x82, 0x00, 0x14 };
	static const uint8_t loongarch_code[] = { 0x0c, 0x00, 0x08, 0x14,
						  0x8c, 0xfd, 0xbf, 0x02 };
	static const uint8_t systemz_code[] = { 0x5a, 0x0f, 0x1f, 0xff, 0xc2,
						0x09, 0x80, 0x00, 0x00, 0x00 };
	static const uint8_t sparc_code[] = { 0x80, 0xa0, 0x40, 0x02 };
	static const uint8_t xtensa_code[] = { 0x60, 0x51, 0x60, 0x1a, 0x23 };

	show_format("PowerPC (cs_ppc.format)", CS_ARCH_PPC,
		    CS_MODE_64 | CS_MODE_BIG_ENDIAN, ppc_code,
		    sizeof(ppc_code));
	show_format("LoongArch (cs_loongarch.format)", CS_ARCH_LOONGARCH,
		    CS_MODE_LOONGARCH32, loongarch_code,
		    sizeof(loongarch_code));
	show_format("SystemZ (cs_systemz.format)", CS_ARCH_SYSTEMZ,
		    CS_MODE_BIG_ENDIAN | CS_MODE_SYSTEMZ_ARCH14, systemz_code,
		    sizeof(systemz_code));
	show_format("Sparc (cs_sparc.format)", CS_ARCH_SPARC,
		    CS_MODE_BIG_ENDIAN, sparc_code, sizeof(sparc_code));
	show_format("Xtensa (cs_xtensa.format)", CS_ARCH_XTENSA,
		    CS_MODE_XTENSA_ESP32, xtensa_code, sizeof(xtensa_code));

	return EXIT_SUCCESS;
}
