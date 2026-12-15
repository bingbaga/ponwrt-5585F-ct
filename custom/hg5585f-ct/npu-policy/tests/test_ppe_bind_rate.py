"""Exercise the final bind-rate writes after AN7581's early initialization."""
import pathlib
import subprocess
import tempfile
import unittest


CUSTOM = pathlib.Path(__file__).resolve().parents[2]
PATCH = CUSTOM / "patches/airoha/999-10-net-airoha-ppe-an7581-bind-rate.patch"

# Unmodified declaration and register-write blocks from airoha_ppe_hw_init()
# after the upstream 997 patch. Unrelated table/port setup is omitted here.
INITIALIZER = """
static void airoha_ppe_hw_init(struct airoha_ppe *ppe)
{
\tu32 sram_ppe_num_data_entries = PPE_SRAM_NUM_ENTRIES, sram_num_entries;
\tu32 sram_tb_size, dram_num_entries;
\tstruct airoha_eth *eth = ppe->eth;
\tint i, sram_num_stats_entries;

\tsram_num_entries = airoha_ppe_get_total_sram_num_entries(ppe);
\tfor (i = 0; i < eth->soc->num_ppe; i++) {
\t\tairoha_fe_rmw(eth, REG_PPE_BIND_RATE(i),
\t\t\t      PPE_BIND_RATE_L2B_BIND_MASK |
\t\t\t      PPE_BIND_RATE_BIND_MASK,
\t\t\t      FIELD_PREP(PPE_BIND_RATE_L2B_BIND_MASK, 0x1e) |
\t\t\t      FIELD_PREP(PPE_BIND_RATE_BIND_MASK, 0x1e));

\t\tairoha_fe_wr(eth, REG_PPE_HASH_SEED(i), PPE_HASH_SEED);
\t\tairoha_fe_clear(eth, REG_PPE_PPE_FLOW_CFG(i),
\t\t\t\tPPE_FLOW_CFG_IP6_6RD_MASK);
\t}
}
"""

HARNESS = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint32_t u32;
struct airoha_eth_soc_data { int num_ppe; };
struct airoha_eth { struct airoha_eth_soc_data *soc; bool an7581; u32 rate[2]; };
struct airoha_ppe { struct airoha_eth *eth; };
#define PPE_SRAM_NUM_ENTRIES 1024
#define PPE_BIND_RATE_L2B_BIND_MASK 0xffff0000U
#define PPE_BIND_RATE_BIND_MASK 0x0000ffffU
#define FIELD_PREP(mask, value) (((u32)(value) << __builtin_ctz(mask)) & (mask))
#define REG_PPE_BIND_RATE(i) (i)
#define REG_PPE_HASH_SEED(i) (2 + (i))
#define PPE_HASH_SEED 0
#define airoha_is_7581(eth) ((eth)->an7581)
#define airoha_ppe_get_total_sram_num_entries(ppe) PPE_SRAM_NUM_ENTRIES
#define airoha_fe_wr(eth, reg, value) ((void)0)
#define airoha_fe_clear(eth, reg, mask) ((void)0)
static void airoha_fe_rmw(struct airoha_eth *eth, int reg, u32 mask, u32 value)
{
    eth->rate[reg] = (eth->rate[reg] & ~mask) | value;
}
"""

CASES = r"""
int main(void)
{
    struct airoha_eth_soc_data soc = { .num_ppe = 2 };
    struct airoha_eth eth = { .soc = &soc, .an7581 = true };
    struct airoha_ppe ppe = { .eth = &eth };

    /* The AN7581-specific initializer has already programmed 5/5. */
    eth.rate[0] = eth.rate[1] = 0x00050005;
    airoha_ppe_hw_init(&ppe);
    printf("an7581 %08x %08x\n", eth.rate[0], eth.rate[1]);

    /* Reinitialization must also restore the default on both instances. */
    eth.rate[0] = 0x00640064;
    eth.rate[1] = 0x001e001e;
    airoha_ppe_hw_init(&ppe);
    printf("reinit %08x %08x\n", eth.rate[0], eth.rate[1]);

    eth.an7581 = false;
    eth.rate[0] = eth.rate[1] = 0;
    airoha_ppe_hw_init(&ppe);
    printf("an7583 %08x %08x\n", eth.rate[0], eth.rate[1]);
    return 0;
}
"""


class PPEBindRateTest(unittest.TestCase):
    def test_final_initializer_sets_both_ppe_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = pathlib.Path(tmp) / "airoha_ppe.c"
            driver.write_text(INITIALIZER)
            if PATCH.exists():
                subprocess.run(
                    ["patch", "--batch", "--fuzz=0", "-s", str(driver), "-i", str(PATCH)],
                    check=True,
                )
            program = pathlib.Path(tmp) / "bind_rate.c"
            program.write_text(HARNESS + driver.read_text() + CASES)
            binary = program.with_suffix("")
            subprocess.run(
                ["cc", "-std=gnu11", "-Wall", "-Werror", "-Wno-unused-variable",
                 "-Wno-unused-but-set-variable", str(program), "-o", str(binary)],
                check=True,
            )
            result = subprocess.run([str(binary)], check=True, text=True, capture_output=True)
            self.assertEqual(result.stdout.splitlines(), [
                "an7581 00050005 00050005",
                "reinit 00050005 00050005",
                "an7583 001e001e 001e001e",
            ])


if __name__ == "__main__":
    unittest.main()
