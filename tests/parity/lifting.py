#!/usr/bin/env python3
"""Compare independent instruction lifts with the pinned Ghidra distribution."""
import argparse
import hashlib
import os
from pathlib import Path
import random
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ARM8_LE_SLA = 'ARM/data/languages/ARM8_le.sla'
ARM8_LE_SHA = '8b30b79d2b5029083d3923905879c5a7b155768cdeb2c6c31a39908ad5e86f9d'
ARM8_BE_SLA = 'ARM/data/languages/ARM8_be.sla'
ARM8_BE_SHA = '0aeaad7eb079dca9fe3538bad75663cba62bd078a9ac44d2e240fbf541424fff'
ARM8M_LE_SLA = 'ARM/data/languages/ARM8m_le.sla'
ARM8M_LE_SHA = 'd780c2fc8414567b568b475686ea39e6171a3c72c8b25c082b2cca1964d3d155'
ARM8M_BE_SLA = 'ARM/data/languages/ARM8m_be.sla'
ARM8M_BE_SHA = 'e2f07f9f80f2ed414bbcc6d94d42b5f3b5e7458e579edc1c63f820f1772e3e4f'
ARM7_LE_SLA = 'ARM/data/languages/ARM7_le.sla'
ARM7_LE_SHA = '551e1ed52b523b31c03b2ca7265f2cf55edb5bef03164bc6822b3f4686763b8f'
ARM7_BE_SLA = 'ARM/data/languages/ARM7_be.sla'
ARM7_BE_SHA = 'ad035760cb9ec6d6d40a501f1f2b1e0b4e9822718d7648fcf03c49300da6d3db'
ARM6_LE_SLA = 'ARM/data/languages/ARM6_le.sla'
ARM6_LE_SHA = '89c2b688d876bdffadf85d795a361dc8609c63795608185ed25e7fe039e8012e'
ARM6_BE_SLA = 'ARM/data/languages/ARM6_be.sla'
ARM6_BE_SHA = '5426bb4a33def1a674416f8c827b6f7e479517fb568ad9f482f6ed6f28b14a43'
ARM5T_LE_SLA = 'ARM/data/languages/ARM5t_le.sla'
ARM5T_LE_SHA = '6308ea007b09049e920ebbc403cec5038179068f82500d388abdb43243b5a347'
ARM5T_BE_SLA = 'ARM/data/languages/ARM5t_be.sla'
ARM5T_BE_SHA = 'c9bb8e7945c488664db96f17c1b903d3268cb7c35919cc163118f5a43dbb96a5'
ARM5_LE_SLA = 'ARM/data/languages/ARM5_le.sla'
ARM5_LE_SHA = '4256b7e688a03f8aeb909693959688109988044893298c8073d8e93f33fb21bf'
ARM5_BE_SLA = 'ARM/data/languages/ARM5_be.sla'
ARM5_BE_SHA = 'e216577e115eef20d85891dfcb7effc6b6f3d1996246f30ce5b34221a6256628'
ARM4T_LE_SLA = 'ARM/data/languages/ARM4t_le.sla'
ARM4T_LE_SHA = '5c70dc35402f4b750166fc3978a40aca3873c7cdbcc12b53eada21be00c4c56e'
ARM4T_BE_SLA = 'ARM/data/languages/ARM4t_be.sla'
ARM4T_BE_SHA = '2fc02666292442fd1ed767f598131e03ce13c11884ed7627778169bc57007314'
ARM4_LE_SLA = 'ARM/data/languages/ARM4_le.sla'
ARM4_LE_SHA = '0f65d40102d4ccf39f5983946477a21d61e67b382f1e62b2e335760e1ef4efc3'
ARM4_BE_SLA = 'ARM/data/languages/ARM4_be.sla'
ARM4_BE_SHA = 'c23ab9926e3fcc151dcc86c9f0a1cd7a46d7a46488e10a25a52a8b02755d99c0'
X86_64_SLA = 'x86/data/languages/x86-64.sla'
X86_64_SHA = '302318e581190f1d5d01c0d10a68e790cbfc2c8429b3127bd3804a19438233cc'
X86_SLA = 'x86/data/languages/x86.sla'
X86_SHA = '48c45845c7246d7396d7b8b3d0652ff8fc91d21da7a43dd60fc47c72b143c13f'
MIPS32BE_SLA = 'MIPS/data/languages/mips32be.sla'
MIPS32BE_SHA = '35e2a6d8dc08c96460189e2e033811e22a3ee1a26f05927ee75c5bae34a731db'
MIPS32LE_SLA = 'MIPS/data/languages/mips32le.sla'
MIPS32LE_SHA = '41292aab14b09adb46fa89382dac083ec90cba8603b5bf3309b404960e890f50'
MIPS32R6BE_SLA = 'MIPS/data/languages/mips32R6be.sla'
MIPS32R6BE_SHA = '1a820a1ee1b4acfa94a3dcea0358a421515fc0628c3aa305eb2800a5bce33548'
MIPS32R6LE_SLA = 'MIPS/data/languages/mips32R6le.sla'
MIPS32R6LE_SHA = '9c5f0c8a5b92cde6a1ad6ce695a9a7b30b9a3bfb8102185e073cfd896d640706'
MIPS64BE_SLA = 'MIPS/data/languages/mips64be.sla'
MIPS64BE_SHA = '2072fa316d24313e23d52163118426b0c3cc1e7119ec2919c0a9bec756f7e099'
MIPS64LE_SLA = 'MIPS/data/languages/mips64le.sla'
MIPS64LE_SHA = '8ba0d2aae851841093decf3ffc379291477b1ed52e046cbb19950635ea538b60'
PPC32_BE_SLA = 'PowerPC/data/languages/ppc_32_be.sla'
PPC32_BE_SHA = '5f31cc8db07e98fb3b10eec98842d7e5b2e266573729bcea1d2e171273757e39'
PPC32_LE_SLA = 'PowerPC/data/languages/ppc_32_le.sla'
PPC32_LE_SHA = '70199dc194459550b601620f7fab31920a17d18e1ef51af3a7ce4e740adfd0a6'
PPC32_4XX_BE_SLA = 'PowerPC/data/languages/ppc_32_4xx_be.sla'
PPC32_4XX_BE_SHA = 'fb21cc8a8eece6b6ae614a604c7e9b2d20bcd026e9e7673e1fd01a8775ff4295'
PPC32_4XX_LE_SLA = 'PowerPC/data/languages/ppc_32_4xx_le.sla'
PPC32_4XX_LE_SHA = '22e1aa697ed70f8107c016d73aecc4730106a291357dc76e226f24903b00b120'
PPC32_QUICC_BE_SLA = 'PowerPC/data/languages/ppc_32_quicciii_be.sla'
PPC32_QUICC_BE_SHA = '60dad91900fb19df3e63eb57fdf31bc006816f8f0674e75462aa6ef2aa775329'
PPC32_QUICC_LE_SLA = 'PowerPC/data/languages/ppc_32_quicciii_le.sla'
PPC32_QUICC_LE_SHA = 'b41de9f989b792421543b7ca71b9ba4b0fba92715a1bbd5ae6038e3ed99b9e32'
PPC32_E500_BE_SLA = 'PowerPC/data/languages/ppc_32_e500_be.sla'
PPC32_E500_BE_SHA = '18a411f30524287d5a3f5240e68e7f97ed66faff8266a11e72437d8ac066f79a'
PPC32_E500_LE_SLA = 'PowerPC/data/languages/ppc_32_e500_le.sla'
PPC32_E500_LE_SHA = '04cea2efd2b99f93643e8009e9d8320aa921de0b18b50c6ebd2303a36a6e7fda'
PPC32_E500MC_BE_SLA = 'PowerPC/data/languages/ppc_32_e500mc_be.sla'
PPC32_E500MC_BE_SHA = '875e5f79ff6dc665f9ef6e0a83a7d22c8fec8c911d34d303940bbec55af461b7'
PPC32_E500MC_LE_SLA = 'PowerPC/data/languages/ppc_32_e500mc_le.sla'
PPC32_E500MC_LE_SHA = '5b3b44b8ed9468fc30ac4deed26f4ea14ab35f106b4a82018f9e993ce8c93aa4'
PPC64_BE_SLA = 'PowerPC/data/languages/ppc_64_be.sla'
PPC64_BE_SHA = '7a09a0b24dac467550551caf432a7c5bef2bb355d2055a647747fc3c67d9b248'
PPC64_LE_SLA = 'PowerPC/data/languages/ppc_64_le.sla'
PPC64_LE_SHA = '6888602d7c7b6b1568b19a314059dae58c80bf3bc5f05b93e44069b132311ec9'
PPC64_ISA_BE_SLA = 'PowerPC/data/languages/ppc_64_isa_be.sla'
PPC64_ISA_BE_SHA = '5296f74992eed696a2e6b32f597636fb7bbf83bd7f55e49c467bbb211a11cad5'
PPC64_ISA_LE_SLA = 'PowerPC/data/languages/ppc_64_isa_le.sla'
PPC64_ISA_LE_SHA = 'c8e449319ac8e9bc8a9dce9f2a3a2721434cbe5f370617ca8e3a1a483f29566b'
PPC64_ISA_ALT_BE_SLA = 'PowerPC/data/languages/ppc_64_isa_altivec_be.sla'
PPC64_ISA_ALT_BE_SHA = '95101e122d4ff3ffc4ffabfa1638abfccc5b04c3baa50c80d233e8f6aaa4dd39'
PPC64_ISA_ALT_LE_SLA = 'PowerPC/data/languages/ppc_64_isa_altivec_le.sla'
PPC64_ISA_ALT_LE_SHA = '5d872e3b66391711aa0de081cc68defbbc90d679a7b80292c3c835c9cc9b09aa'
PPC64_ISA_VLE_BE_SLA = 'PowerPC/data/languages/ppc_64_isa_vle_be.sla'
PPC64_ISA_VLE_BE_SHA = '0fe64048c017fbd3d7bcabcba89d445c39460b38413b0b3c85b8a04061e3b4da'
PPC64_ISA_VLE_ALT_BE_SLA = 'PowerPC/data/languages/ppc_64_isa_altivec_vle_be.sla'
PPC64_ISA_VLE_ALT_BE_SHA = 'cbb8570b31616df089430332e51dcd55a5562ab702ba3b2aacbe0ea6a12fe82b'
AARCH64_SLA = 'AARCH64/data/languages/AARCH64.sla'
AARCH64_SHA = '7cb361638886770685619f74488782a8afbdeb7fc8c8e89e974f13782c1e3c7f'
AARCH64_BE_SLA = 'AARCH64/data/languages/AARCH64BE.sla'
AARCH64_BE_SHA = '3635af997f3e7960ed2c1ea57cf99828eee67e9fc9a33c6ad6755fa3b8947e80'
AARCH64_APPLE_SLA = 'AARCH64/data/languages/AARCH64_AppleSilicon.sla'
AARCH64_APPLE_SHA = '477367360e96c199d908d24bfadd6fed10247de9419210e4429467a280cbe99a'
RISCV32_SLA = 'RISCV/data/languages/riscv.ilp32d.sla'
RISCV32_SHA = '1344c5d0875db3602a9d2a2752bf4d58d1fc6b495386465bb6a8bde29e5b4d6a'
ANDESTAR_V5_SLA = 'RISCV/data/languages/andestar_v5.sla'
ANDESTAR_V5_SHA = '23faf9754555e0af08bdb7dca13618cdd0a399598a957517d1a95b622308264f'
RISCV64_SLA = 'RISCV/data/languages/riscv.lp64d.sla'
RISCV64_SHA = 'f9b79778dac6ed67836795cdc783b19be624fd78bbe51b937f54ce3b9f7af207'
TI_MSP430_SLA = 'TI_MSP430/data/languages/TI_MSP430.sla'
TI_MSP430_SHA = '77784a481bffb999760838d0b87d8e308927c16de9c4a2d648f5ab59646ed08a'
TI_MSP430X_SLA = 'TI_MSP430/data/languages/TI_MSP430X.sla'
TI_MSP430X_SHA = 'f0e7fbe723fa055ad60c8010ba95fcce59eb112d03b6e63dec0722bd7fff6008'
AVR32_SLA = 'Atmel/data/languages/avr32a.sla'
AVR32_SHA = '9633b6cbeee12b20b65723505bf2dbb70282fe8ab0acfaa25e9600e980334acb'
AVR8_SLA = 'Atmel/data/languages/avr8.sla'
AVR8_SHA = '1d40b91a0a7dda1b64d79f7789fd6a1b46104b3c11f39ad8674f5c7091d65096'
AVR8EIND_SLA = 'Atmel/data/languages/avr8eind.sla'
AVR8EIND_SHA = '029bcee102ac96a0e8d900dff30e350e3f61a06001e7d3a10f7c96af7c2fbca1'
AVR8XMEGA_SLA = 'Atmel/data/languages/avr8xmega.sla'
AVR8XMEGA_SHA = '6b601650cba585aa5aa55cfb14114ef3dc103343a9b4e685a77c59d1104de0aa'
PIC12C5XX_SLA = 'PIC/data/languages/pic12c5xx.sla'
PIC12C5XX_SHA = '21ec6a2e5a672541728fda0157f8b42a80d7d72f3569aecc7d320b30c7ea9d91'
PIC16_SLA = 'PIC/data/languages/pic16.sla'
PIC16_SHA = '1d0fa01e7492f37984499c4f60a4ce5ee95203d416c48bc65b28d7b09de086fc'
PIC16C5X_SLA = 'PIC/data/languages/pic16c5x.sla'
PIC16C5X_SHA = '55c62d07b60ffdbf7c9ef1f8423f5a57b3659a33a57f7b5d51793ff7cd1edfd2'
PIC16F_SLA = 'PIC/data/languages/pic16f.sla'
PIC16F_SHA = '1d0dc74a477117aef40e490541304a2ddb0e1773b65cc1b9d0db83420db226b2'
PIC17C7XX_SLA = 'PIC/data/languages/pic17c7xx.sla'
PIC17C7XX_SHA = '4e5e8379e70f8c7e788539db21eb5c6ff535dd2eb3f98adb632b3c4f4480f751'
PIC18_SLA = 'PIC/data/languages/pic18.sla'
PIC18_SHA = '8605fe6c68d8e0ba8023e9135a16fc040da187cb63cf791b053ab06ae39c649d'
PIC24E_SLA = 'PIC/data/languages/PIC24E.sla'
PIC24E_SHA = '51a07d538ef949fd616a94e345bde7a5e55a2980f4c6e3db0579ec4187306b58'
PIC24F_SLA = 'PIC/data/languages/PIC24F.sla'
PIC24F_SHA = '0d0b84268da8de433a0d031c209edd817780aa62b5c24ef0d2bf9c29a8cc773d'
PIC24H_SLA = 'PIC/data/languages/PIC24H.sla'
PIC24H_SHA = '0d0b84268da8de433a0d031c209edd817780aa62b5c24ef0d2bf9c29a8cc773d'
DSPIC30F_SLA = 'PIC/data/languages/dsPIC30F.sla'
DSPIC30F_SHA = '01dc4cc7e2f873c79ae81e0a03113ecf032c96128680c17d830b142a9f01fad4'
DSPIC33F_SLA = 'PIC/data/languages/dsPIC33F.sla'
DSPIC33F_SHA = '627f05a642b7e847d8cfce8647ffb096ced25f6ee82b3dea637a8a7ec457cd61'
DSPIC33E_SLA = 'PIC/data/languages/dsPIC33E.sla'
DSPIC33E_SHA = 'b4b76a841b96efbb959aded266f0d1f540437d374f437c6da5e9345ea7e73450'
DSPIC33C_SLA = 'PIC/data/languages/dsPIC33C.sla'
DSPIC33C_SHA = 'e21813d734a541306e2aab4e78aa79d17985da8fe954a6c12a9f454bf3d7eb67'
M6502_SLA = '6502/data/languages/6502.sla'
M6502_SHA = '6e9528e7f417b815f7dfdaaec357a5ebd975525e31c4d7c456694c1e99743d92'
M65C02_SLA = '6502/data/languages/65c02.sla'
M65C02_SHA = '6995ea3f14fc851009924d69ab06d47fee611dca50614c7e6761f555d8fc5ac1'
M68040_SLA = '68000/data/languages/68040.sla'
M68040_SHA = 'ac4b2b4b9f80e9dbeafb8162682b96fe8654bc446a5a70e6fe55a55bfe662de1'
M68030_SLA = '68000/data/languages/68030.sla'
M68030_SHA = '7a8ae2a92aabf6a6a4569732ba4e12024374bc0461fea5da858e8e7b10e45007'
M68020_SLA = '68000/data/languages/68020.sla'
M68020_SHA = '01206e63dfd2224c43855b6bd2506604773ea67c59b0cd58c3c9fb2fd299d351'
COLDFIRE_SLA = '68000/data/languages/coldfire.sla'
COLDFIRE_SHA = '77c80d4eb7f0a892860cf2bc1bc4b1c2a329347ce842b5f6c49798d694716372'
CPU32_SLA = '68000/data/languages/CPU32.sla'
CPU32_SHA = 'bff561767a89bfad30f763a3f5b7b8682ff92e3346738a89780c2833f17f405f'
I8048_SLA = '8048/data/languages/8048.sla'
I8048_SHA = 'e28cd428a1d5010040efe97392fb9194fa38e596d2ef1c384cd2683b4d4889ce'
I8051_SLA = '8051/data/languages/8051.sla'
I8051_SHA = '4d29c923805e6d56223c04bce9e3cdf22e2bc4d2d50acea44cf142f9daed124f'
I80251_SLA = '8051/data/languages/80251.sla'
I80251_SHA = '8f8daba41465e36c76b62c2ea0a1e1ac7e3dfa265f36e9a00b29d09e22bdbd89'
I80390_SLA = '8051/data/languages/80390.sla'
I80390_SHA = '1a27344c020677c6050083f4fbd975a974ac678c206b4835be17bf3bc3f6468b'
MX51_SLA = '8051/data/languages/mx51.sla'
MX51_SHA = '2d3f47ad3bc5b460ef2a0b7306ad0ad297a2ff9e71153c85c2eb8de823fb4111'
CIP51_SLA = '8051/data/languages/cip-51.sla'
CIP51_SHA = '5672affd2cae696230198b37b99d56cf677b2a495231870e9274d6e029bcf27c'
I8085_SLA = '8085/data/languages/8085.sla'
I8085_SHA = '4fb6e2bacb905f0cd4077bf3b061817c93e88fd0e8151d847073ce28d04f74a7'
BPF_SLA = 'BPF/data/languages/BPF_le.sla'
BPF_SHA = '39b279b51f1060c75a7dc9e044112218e27bf0d59d6289eae52c1624cff5bf5c'
CP1600_SLA = 'CP1600/data/languages/CP1600.sla'
CP1600_SHA = '74a74f6bbedfd1bc9b02e37ef36ade68f31d118203568e77db5480b27a89cc1f'
CR16C_SLA = 'CR16/data/languages/CR16C.sla'
CR16C_SHA = '2d5729004661d36537815d1cb3e2b5de699dd97c6e6b1780395807fe4575c972'
DATA_LE_SLA = 'DATA/data/languages/data-le-64.sla'
DATA_LE_SHA = 'c43616598c68768ab4340d778b450304e4f8a3f04948061310d1de0de9b305d3'
DATA_BE_SLA = 'DATA/data/languages/data-be-64.sla'
DATA_BE_SHA = '328866e29f27b12d30bea4c7f46adb129e96e37d4e3b9a493d8102e45b174e79'
DALVIK_BASE_SLA = 'Dalvik/data/languages/Dalvik_Base.sla'
DALVIK_BASE_SHA = '88f751321f26279e7467a46f8d7e7d5e1e764f080a1464bd4648cc9a7ff720da'
DALVIK_DEX_KITKAT_SLA = 'Dalvik/data/languages/Dalvik_DEX_KitKat.sla'
DALVIK_DEX_KITKAT_SHA = '9de5c5c99ed1bdae7f0a21bf3c2f1b8c40a4f31954f542d2c40a9be3311c16b8'
DALVIK_ODEX_KITKAT_SLA = 'Dalvik/data/languages/Dalvik_ODEX_KitKat.sla'
DALVIK_ODEX_KITKAT_SHA = 'd11aa256c92a6c517bb7a2e50cbf4ba5e230cacc7ba40d30569640e9b2035b62'
DALVIK_DEX_LOLLIPOP_SLA = 'Dalvik/data/languages/Dalvik_DEX_Lollipop.sla'
DALVIK_DEX_MARSHMALLOW_SLA = 'Dalvik/data/languages/Dalvik_DEX_Marshmallow.sla'
DALVIK_DEX_MARSHMALLOW_SHA = 'b8cd34f24194ff115da38189af0d162954a778cc79680b85f4460fdb74805e3e'
DALVIK_DEX_NOUGAT_SLA = 'Dalvik/data/languages/Dalvik_DEX_Nougat.sla'
DALVIK_DEX_NOUGAT_SHA = '2cccbf07ff6a001feb8d1d9b0e2ea7bcd0c8c73eaf2824c9abe767a2d01c48f3'
DALVIK_DEX_OREO_SLA = 'Dalvik/data/languages/Dalvik_DEX_Oreo.sla'
DALVIK_DEX_OREO_SHA = '1e0a18b2c4cf50816522a4cb189081b5bdfa88af3020dcc23dbd1385190d4f19'
DALVIK_DEX_PIE_SLA = 'Dalvik/data/languages/Dalvik_DEX_Pie.sla'
DALVIK_DEX_PIE_SHA = 'fb25f0c3d16033561e623a0494ee4ce7852d75da0121209291e38a6d265630ba'
DALVIK_DEX_ANDROID10_SLA = 'Dalvik/data/languages/Dalvik_DEX_Android10.sla'
DALVIK_DEX_ANDROID11_SLA = 'Dalvik/data/languages/Dalvik_DEX_Android11.sla'
DALVIK_DEX_ANDROID12_SLA = 'Dalvik/data/languages/Dalvik_DEX_Android12.sla'
DALVIK_DEX_ANDROID12_SHA = '5fe0fe31a4214204f4eb0cfe1ff2a5e312ec9f5682654e66eac1658277175f86'
HC05_SLA = 'HCS08/data/languages/HC05.sla'
HC05_SHA = 'd0d62a84739892ea7dad1b5e5ff8d081e9534ec78479aa7d483d584e2f0ff758'
HC08_SLA = 'HCS08/data/languages/HC08.sla'
HC08_SHA = 'ec258b9cde089a91f341b4d62fa2d44b59b42bb660113e8a77e751c5ef9dbcfd'
HCS08_SLA = 'HCS08/data/languages/HCS08.sla'
HCS08_SHA = 'cd49d7de045b8179253443292c39b0ffbff1e3740d767e25dd50edbddfcaabc1'
HC12_SLA = 'HCS12/data/languages/HC12.sla'
HC12_SHA = '757dd04434a0b03e46f74df12acbbd4536ef9f0ca957200a448b8fc06dbaba44'
HCS12_SLA = 'HCS12/data/languages/HCS12.sla'
HCS12_SHA = '52846f0a01c53dd113c2e4f2f4f30f0a8258de01c88bbddf137e80001ea60a3c'
HCS12X_SLA = 'HCS12/data/languages/HCS12X.sla'
HCS12X_SHA = '980ece386543d2023884caa554f44cd29ec9e7deb46f3550f36a41d0ece6f80d'
HEXAGON_SLA = 'Hexagon/data/languages/hexagon.sla'
HEXAGON_SHA = 'f1921f5a5fbf23b882b4727387b2c8a3dd0e39bac9497e1449a41f1e3c76e8b4'
JVM_SLA = 'JVM/data/languages/JVM.sla'
JVM_SHA = '71f5050d34f7e9809d52825d2543dc819db56dc2bb4728b909c844015521c2d4'
LOONGARCH32_F32_SLA = 'Loongarch/data/languages/loongarch32_f32.sla'
LOONGARCH32_F32_SHA = 'ecb9f758bdd12b5f2c5345f5959ef47dfdc52faa3eb5b04ece777dab611eebc8'
LOONGARCH32_F64_SLA = 'Loongarch/data/languages/loongarch32_f64.sla'
LOONGARCH32_F64_SHA = '9e8e7ff5c677c0393d3cba3421fa5e8e18626a3fdf52a4d254a6c02a050a4e7c'
LOONGARCH64_F32_SLA = 'Loongarch/data/languages/loongarch64_f32.sla'
LOONGARCH64_F32_SHA = 'ce8b5899add0f60bd5d7fa55aa8e29454152db43fc57a2c15fec4ab44a7b67ae'
LOONGARCH64_F64_SLA = 'Loongarch/data/languages/loongarch64_f64.sla'
LOONGARCH64_F64_SHA = 'f2092973124039dbf8e60c66f10919965069c06ef4b1c0e13a36f85e30a746e8'
M16C_60_SLA = 'M16C/data/languages/M16C_60.sla'
M16C_60_SHA = '759b54687a21e86e8033d5f1bad64297df0dd4d9eebafbe523716a9e55726789'
M16C_80_SLA = 'M16C/data/languages/M16C_80.sla'
M16C_80_SHA = '7e17d138085c78136dd29c491bc43b7f51f6a3a426fda00e4c34937823591c27'
M8C_SLA = 'M8C/data/languages/m8c.sla'
M8C_SHA = 'd5ca9c249ccb706389ca2ebeed73953a894c98abec3923e815095071aaa3b494'
M6805_SLA = 'MC6800/data/languages/6805.sla'
M6805_SHA = '28ccf0129d90e42996da0ca54a7bbad7ae2da10a3d1a8b6b2e2f72c8ca1109f1'
M6809_SLA = 'MC6800/data/languages/6809.sla'
M6809_SHA = '6ee1d84b350e364f45b3645370ab587e765b64849c5a3c78e52f195ee7fec5e4'
H6309_SLA = 'MC6800/data/languages/H6309.sla'
H6309_SHA = '4b6cac408fc3c474215514a26109a5a14b12a4e44af27219f13f9ac1e2d55457'
MCS96_SLA = 'MCS96/data/languages/MCS96.sla'
MCS96_SHA = '016656b599f17addf4f5735be5a645e8f4134ab8bc7fe6d0e061d3d83ded3320'
NDS32_BE_SLA = 'NDS32/data/languages/nds32be.sla'
NDS32_BE_SHA = 'fc3d9c1b21b5e9b187ee85c4287f1855481f1142c1d161d2cd542f03b045785d'
NDS32_LE_SLA = 'NDS32/data/languages/nds32le.sla'
NDS32_LE_SHA = 'd9733d8d31eac2910f8cce9c9b6496a4bfee955572790bf4aa53ce29c3efe1f5'
PA_RISC_SLA = 'PA-RISC/data/languages/pa-risc32be.sla'
PA_RISC_SHA = '5ceaf3269fdee8fe69d36db0f5ebcb0bbd3c2ee420b7e99a2084347079bd1975'
SPARC32_SLA = 'Sparc/data/languages/SparcV9_32.sla'
SPARC32_SHA = '422396d494abb27b607ddae657a7aba9c702eff54328c240af80298f493174b0'
SPARC64_SLA = 'Sparc/data/languages/SparcV9_64.sla'
SPARC64_SHA = '96b8ccfebe685747f5891b210d89124f3359c0b650b936a21d67fc5036033132'
SH1_SLA = 'SuperH/data/languages/sh-1.sla'
SH1_SHA = '09647ec8ca45923fb42347745a302432019238438391b625d2656ca7812a5986'
SH2_SLA = 'SuperH/data/languages/sh-2.sla'
SH2_SHA = '7e2c5f4aed8bdfeb8ea5d87b12e20325da0761c617e95a3db7e6863421c5b37a'
SH2A_SLA = 'SuperH/data/languages/sh-2a.sla'
SH2A_SHA = 'faa1297316ca9b3ce9a994014b5995f0136f910b481475c187c59bb4d3067e2f'
SUPERH4_BE_SLA = 'SuperH4/data/languages/SuperH4_be.sla'
SUPERH4_BE_SHA = 'cccb6f60718f63ad1ad79147b12b45c04209bcf85e297ea17e3ca5deb69d8089'
SUPERH4_LE_SLA = 'SuperH4/data/languages/SuperH4_le.sla'
SUPERH4_LE_SHA = 'a695b1031228f8ef0e398ae52e64eb729fd4ca43c8f1d268894d60793732147a'
EBPF_BE_SLA = 'eBPF/data/languages/eBPF_be.sla'
EBPF_BE_SHA = 'aa5b31166841ff435d8383b15129b86f629c5020ce98badca38dc9b11cbaad6b'
EBPF_LE_SLA = 'eBPF/data/languages/eBPF_le.sla'
EBPF_LE_SHA = '7e7c00ceace981d66c3cc285ffb72a6c013d344f135f3260e0e9cfae9558e346'
V850_SLA = 'V850/data/languages/V850.sla'
V850_SHA = '56609ad2858f5690fba25a40f07ac2f2a180d085597d1b0c3b0caf1b03f66df7'
V850E3_SLA = 'V850/data/languages/V850e3.sla'
V850E3_SHA = 'e0ca53f60a0d06e32b6bd7686fc24308b3195dd88a97c4240ef76341abccbd11'
XTENSA_BE_SLA = 'Xtensa/data/languages/xtensa_be.sla'
XTENSA_BE_SHA = 'fed06f134b3603ea4ace8d37e1e48c803b6fb3f6b8133eaabad3ff52608dae44'
XTENSA_LE_SLA = 'Xtensa/data/languages/xtensa_le.sla'
XTENSA_LE_SHA = 'bfdc20636bb83bb0967dbe3dd348c239af8cb349a414abadecc003142e85c54c'
Z80_SLA = 'Z80/data/languages/z80.sla'
Z80_SHA = '3b19c88e6411ed4f76d253f42301bee77e5e13c162c1b14af488dcd7af570d2d'
Z180_SLA = 'Z80/data/languages/z180.sla'
Z180_SHA = 'e8f7aa75099f7ba0a512e78419ffcf0c392c1d4c193a0fb9228e67998a9f4184'
TRICORE_SLA = 'tricore/data/languages/tricore.sla'
TRICORE_SHA = '0a4b927112c6862cad83b061baf05a23c5369067cd479fe09484f4c5d8cb76af'
TOY_BE_SLA = 'Toy/data/languages/toy_be.sla'
TOY_BE_SHA = 'cbfd9ec05597c3603f72c2caac330e6cec2908708747777555cba3a0ad8253c5'
TOY_BE_POS_STACK_SLA = 'Toy/data/languages/toy_be_posStack.sla'
TOY_BE_POS_STACK_SHA = 'fc16a2b68f29581b2f08b4bc7a8a059929b4006b231b43e07a48547bf8f26b4d'
TOY_LE_SLA = 'Toy/data/languages/toy_le.sla'
TOY_LE_SHA = '1f7502e2cb72dfb35980546d9b1ad2f5cfa1efec957ecb8700764cf4ae52c5c4'
TOY_WSZ_BE_SLA = 'Toy/data/languages/toy_wsz_be.sla'
TOY_WSZ_BE_SHA = '02012164ec2bac9eaa6b57b492c9de9fcf79671af509da3daed9bea5d592e886'
TOY_WSZ_LE_SLA = 'Toy/data/languages/toy_wsz_le.sla'
TOY_WSZ_LE_SHA = 'abdf0b5318eda681ca4b4c7bddbb12c0417848748e5b8c829881e0e3471badab'
TOY64_BE_SLA = 'Toy/data/languages/toy64_be.sla'
TOY64_BE_SHA = 'e83a70e4f0e76672dd44cfb0cddcbd9b0fea6ecbe7dfbc141f7360c71ad6166f'
TOY64_BE_HARVARD_SLA = 'Toy/data/languages/toy64_be_harvard.sla'
TOY64_BE_HARVARD_SHA = 'e361a87ac35b66304e5c408b17d8b14bd971291b525a4ca157a2e0151fef3e3b'
TOY64_BE_HARVARD_REV_SLA = 'Toy/data/languages/toy64_be_harvard_rev.sla'
TOY64_BE_HARVARD_REV_SHA = '56b9aaedb3d022302bb6b2612d34df595dc0cc63db67babf0a89d2a8bc382515'
TOY64_LE_SLA = 'Toy/data/languages/toy64_le.sla'
TOY64_LE_SHA = '308c1dd02b2023f249e6944b5b771cde289b347af4917479a335585a5d132f91'
TOY_BUILDER_BE_SLA = 'Toy/data/languages/toy_builder_be.sla'
TOY_BUILDER_BE_SHA = '72e15a68fc66e64231489720a90668feb9e37beedc197caf8316e059c704ae1a'
TOY_BUILDER_LE_SLA = 'Toy/data/languages/toy_builder_le.sla'
TOY_BUILDER_LE_SHA = 'a5471666dae00de2193b6d79234e40a7d1af0e6a587bef3004d0944625a16208'
TOY_BUILDER_BE_ALIGN2_SLA = 'Toy/data/languages/toy_builder_be_align2.sla'
TOY_BUILDER_BE_ALIGN2_SHA = 'da2159d87bf5574d5e3b71cc31226457e7f738d66542be22fb7c29c02cbd5c2d'
TOY_BUILDER_LE_ALIGN2_SLA = 'Toy/data/languages/toy_builder_le_align2.sla'
TOY_BUILDER_LE_ALIGN2_SHA = 'a4ccf7dc84d9f6ce2b4f520cc027625511babea2022a72a85044715ed976d44f'
LANGUAGES = {
    'arm32': ('ARM:LE:32:v8', ARM8_LE_SLA, 'arm32', ARM8_LE_SHA),
    'thumb': ('ARM:LE:32:v8T', ARM8_LE_SLA, 'thumb', ARM8_LE_SHA),
    'arm-v8-be': ('ARM:BE:32:v8', ARM8_BE_SLA, 'arm-v8-be', ARM8_BE_SHA),
    'arm-v8t-be': ('ARM:BE:32:v8T', ARM8_BE_SLA, 'arm-v8t-be', ARM8_BE_SHA),
    'arm-v8-lebe': ('ARM:LEBE:32:v8LEInstruction', ARM8_LE_SLA, 'arm-v8-lebe', ARM8_LE_SHA),
    'arm-v8m-le': ('ARM:LE:32:v8-m', ARM8M_LE_SLA, 'arm-v8m-le', ARM8M_LE_SHA),
    'arm-v8m-be': ('ARM:BE:32:v8-m', ARM8M_BE_SLA, 'arm-v8m-be', ARM8M_BE_SHA),
    'arm-v7-le': ('ARM:LE:32:v7', ARM7_LE_SLA, 'arm-v7-le', ARM7_LE_SHA),
    'arm-v7-be': ('ARM:BE:32:v7', ARM7_BE_SLA, 'arm-v7-be', ARM7_BE_SHA),
    'arm-v7-lebe': ('ARM:LEBE:32:v7LEInstruction', ARM7_LE_SLA, 'arm-v7-lebe', ARM7_LE_SHA),
    'arm-cortex-le': ('ARM:LE:32:Cortex', ARM7_LE_SLA, 'arm-cortex-le', ARM7_LE_SHA),
    'arm-cortex-be': ('ARM:BE:32:Cortex', ARM7_BE_SLA, 'arm-cortex-be', ARM7_BE_SHA),
    'arm-v6-le': ('ARM:LE:32:v6', ARM6_LE_SLA, 'arm-v6-le', ARM6_LE_SHA),
    'arm-v6-be': ('ARM:BE:32:v6', ARM6_BE_SLA, 'arm-v6-be', ARM6_BE_SHA),
    'arm-v5t-le': ('ARM:LE:32:v5t', ARM5T_LE_SLA, 'arm-v5t-le', ARM5T_LE_SHA),
    'arm-v5t-be': ('ARM:BE:32:v5t', ARM5T_BE_SLA, 'arm-v5t-be', ARM5T_BE_SHA),
    'arm-v5-le': ('ARM:LE:32:v5', ARM5_LE_SLA, 'arm-v5-le', ARM5_LE_SHA),
    'arm-v5-be': ('ARM:BE:32:v5', ARM5_BE_SLA, 'arm-v5-be', ARM5_BE_SHA),
    'arm-v4t-le': ('ARM:LE:32:v4t', ARM4T_LE_SLA, 'arm-v4t-le', ARM4T_LE_SHA),
    'arm-v4t-be': ('ARM:BE:32:v4t', ARM4T_BE_SLA, 'arm-v4t-be', ARM4T_BE_SHA),
    'arm-v4-le': ('ARM:LE:32:v4', ARM4_LE_SLA, 'arm-v4-le', ARM4_LE_SHA),
    'arm-v4-be': ('ARM:BE:32:v4', ARM4_BE_SLA, 'arm-v4-be', ARM4_BE_SHA),
    'x86-64': ('x86:LE:64:default', X86_64_SLA, 'lift', X86_64_SHA),
    'x86-64-compat32': ('x86:LE:64:compat32', X86_64_SLA, 'x86-64-compat32', X86_64_SHA),
    'x86-32': ('x86:LE:32:default', X86_SLA, 'x86-32', X86_SHA),
    'x86-32-smm': ('x86:LE:32:System Management Mode', X86_SLA, 'x86-32-smm', X86_SHA),
    'x86-16-protected': ('x86:LE:16:Protected Mode', X86_SLA, 'x86-16-protected', X86_SHA),
    'x86-16-real': ('x86:LE:16:Real Mode', X86_SLA, 'x86-16-real', X86_SHA),
    'aarch64': ('AARCH64:LE:64:v8A', AARCH64_SLA, 'aarch64', AARCH64_SHA),
    'aarch64-be': ('AARCH64:BE:64:v8A', AARCH64_BE_SLA, 'aarch64-be', AARCH64_BE_SHA),
    'aarch64-le-ilp32': ('AARCH64:LE:32:ilp32', AARCH64_SLA, 'aarch64-le-ilp32', AARCH64_SHA),
    'aarch64-be-ilp32': ('AARCH64:BE:32:ilp32', AARCH64_BE_SLA, 'aarch64-be-ilp32', AARCH64_BE_SHA),
    'aarch64-apple': ('AARCH64:LE:64:AppleSilicon', AARCH64_APPLE_SLA, 'aarch64-apple', AARCH64_APPLE_SHA),
    'powerpc32': ('PowerPC:BE:32:default', PPC32_BE_SLA, 'powerpc32', PPC32_BE_SHA),
    'powerpc32-le': ('PowerPC:LE:32:default', PPC32_LE_SLA, 'powerpc32-le', PPC32_LE_SHA),
    'powerpc32-be-4xx': ('PowerPC:BE:32:4xx', PPC32_4XX_BE_SLA, 'powerpc32-be-4xx', PPC32_4XX_BE_SHA),
    'powerpc32-le-4xx': ('PowerPC:LE:32:4xx', PPC32_4XX_LE_SLA, 'powerpc32-le-4xx', PPC32_4XX_LE_SHA),
    'powerpc32-be-mpc8270': ('PowerPC:BE:32:MPC8270', PPC32_QUICC_BE_SLA, 'powerpc32-be-mpc8270', PPC32_QUICC_BE_SHA),
    'powerpc32-be-quicc': ('PowerPC:BE:32:QUICC', PPC32_QUICC_BE_SLA, 'powerpc32-be-quicc', PPC32_QUICC_BE_SHA),
    'powerpc32-le-quicc': ('PowerPC:LE:32:QUICC', PPC32_QUICC_LE_SLA, 'powerpc32-le-quicc', PPC32_QUICC_LE_SHA),
    'powerpc32-be-e500': ('PowerPC:BE:32:e500', PPC32_E500_BE_SLA, 'powerpc32-be-e500', PPC32_E500_BE_SHA),
    'powerpc32-le-e500': ('PowerPC:LE:32:e500', PPC32_E500_LE_SLA, 'powerpc32-le-e500', PPC32_E500_LE_SHA),
    'powerpc32-be-e500mc': ('PowerPC:BE:32:e500mc', PPC32_E500MC_BE_SLA, 'powerpc32-be-e500mc', PPC32_E500MC_BE_SHA),
    'powerpc32-le-e500mc': ('PowerPC:LE:32:e500mc', PPC32_E500MC_LE_SLA, 'powerpc32-le-e500mc', PPC32_E500MC_LE_SHA),
    'powerpc64': ('PowerPC:BE:64:default', PPC64_BE_SLA, 'powerpc64', PPC64_BE_SHA),
    'powerpc64-le': ('PowerPC:LE:64:default', PPC64_LE_SLA, 'powerpc64-le', PPC64_LE_SHA),
    'powerpc64-be-32addr': ('PowerPC:BE:64:64-32addr', PPC64_BE_SLA, 'powerpc64-be-32addr', PPC64_BE_SHA),
    'powerpc64-le-32addr': ('PowerPC:LE:64:64-32addr', PPC64_LE_SLA, 'powerpc64-le-32addr', PPC64_LE_SHA),
    'powerpc64-be-a2-32addr': ('PowerPC:BE:64:A2-32addr', PPC64_ISA_BE_SLA, 'powerpc64-be-a2-32addr', PPC64_ISA_BE_SHA),
    'powerpc64-le-a2-32addr': ('PowerPC:LE:64:A2-32addr', PPC64_ISA_LE_SLA, 'powerpc64-le-a2-32addr', PPC64_ISA_LE_SHA),
    'powerpc64-be-a2alt': ('PowerPC:BE:64:A2ALT', PPC64_ISA_ALT_BE_SLA, 'powerpc64-be-a2alt', PPC64_ISA_ALT_BE_SHA),
    'powerpc64-le-a2alt': ('PowerPC:LE:64:A2ALT', PPC64_ISA_ALT_LE_SLA, 'powerpc64-le-a2alt', PPC64_ISA_ALT_LE_SHA),
    'powerpc64-be-a2alt-32addr': ('PowerPC:BE:64:A2ALT-32addr', PPC64_ISA_ALT_BE_SLA, 'powerpc64-be-a2alt-32addr', PPC64_ISA_ALT_BE_SHA),
    'powerpc64-le-a2alt-32addr': ('PowerPC:LE:64:A2ALT-32addr', PPC64_ISA_ALT_LE_SLA, 'powerpc64-le-a2alt-32addr', PPC64_ISA_ALT_LE_SHA),
    'powerpc64-be-vle-32addr': ('PowerPC:BE:64:VLE-32addr', PPC64_ISA_VLE_BE_SLA, 'powerpc64-be-vle-32addr', PPC64_ISA_VLE_BE_SHA),
    'powerpc64-be-vlealt-32addr': ('PowerPC:BE:64:VLEALT-32addr', PPC64_ISA_VLE_ALT_BE_SLA, 'powerpc64-be-vlealt-32addr', PPC64_ISA_VLE_ALT_BE_SHA),
    'riscv32': ('RISCV:LE:32:default', RISCV32_SLA, 'riscv32', RISCV32_SHA),
    'riscv32-andestar-v5': ('RISCV:LE:32:AndeStar_v5', ANDESTAR_V5_SLA, 'riscv32-andestar-v5', ANDESTAR_V5_SHA),
    'riscv32-i': ('RISCV:LE:32:RV32I', RISCV32_SLA, 'riscv32-i', RISCV32_SHA),
    'riscv32-ic': ('RISCV:LE:32:RV32IC', RISCV32_SLA, 'riscv32-ic', RISCV32_SHA),
    'riscv32-imc': ('RISCV:LE:32:RV32IMC', RISCV32_SLA, 'riscv32-imc', RISCV32_SHA),
    'riscv32-g': ('RISCV:LE:32:RV32G', RISCV32_SLA, 'riscv32-g', RISCV32_SHA),
    'riscv32-gc': ('RISCV:LE:32:RV32GC', RISCV32_SLA, 'riscv32-gc', RISCV32_SHA),
    'riscv64': ('RISCV:LE:64:default', RISCV64_SLA, 'riscv64', RISCV64_SHA),
    'riscv64-i': ('RISCV:LE:64:RV64I', RISCV64_SLA, 'riscv64-i', RISCV64_SHA),
    'riscv64-ic': ('RISCV:LE:64:RV64IC', RISCV64_SLA, 'riscv64-ic', RISCV64_SHA),
    'riscv64-g': ('RISCV:LE:64:RV64G', RISCV64_SLA, 'riscv64-g', RISCV64_SHA),
    'riscv64-gc': ('RISCV:LE:64:RV64GC', RISCV64_SLA, 'riscv64-gc', RISCV64_SHA),
    'mips32-be': ('MIPS:BE:32:default', MIPS32BE_SLA, 'mips32-be', MIPS32BE_SHA),
    'mips32-le': ('MIPS:LE:32:default', MIPS32LE_SLA, 'mips32-le', MIPS32LE_SHA),
    'mips32-be-16e': ('MIPS:BE:32:16e', MIPS32BE_SLA, 'mips32-be-16e', MIPS32BE_SHA),
    'mips32-le-16e': ('MIPS:LE:32:16e', MIPS32LE_SLA, 'mips32-le-16e', MIPS32LE_SHA),
    'mips32-be-r6': ('MIPS:BE:32:R6', MIPS32R6BE_SLA, 'mips32-be-r6', MIPS32R6BE_SHA),
    'mips32-le-r6': ('MIPS:LE:32:R6', MIPS32R6LE_SLA, 'mips32-le-r6', MIPS32R6LE_SHA),
    'mips32-be-micro': ('MIPS:BE:32:micro', MIPS32BE_SLA, 'mips32-be-micro', MIPS32BE_SHA),
    'mips32-le-micro': ('MIPS:LE:32:micro', MIPS32LE_SLA, 'mips32-le-micro', MIPS32LE_SHA),
    'mips64-be': ('MIPS:BE:64:default', MIPS64BE_SLA, 'mips64-be', MIPS64BE_SHA),
    'mips64-le': ('MIPS:LE:64:default', MIPS64LE_SLA, 'mips64-le', MIPS64LE_SHA),
    'mips64-be-16e': ('MIPS:BE:64:16e', MIPS64BE_SLA, 'mips64-be-16e', MIPS64BE_SHA),
    'mips64-le-16e': ('MIPS:LE:64:16e', MIPS64LE_SLA, 'mips64-le-16e', MIPS64LE_SHA),
    'mips64-be-micro': ('MIPS:BE:64:micro', MIPS64BE_SLA, 'mips64-be-micro', MIPS64BE_SHA),
    'mips64-le-micro': ('MIPS:LE:64:micro', MIPS64LE_SLA, 'mips64-le-micro', MIPS64LE_SHA),
    'mips64-be-r6': ('MIPS:BE:64:R6', MIPS64BE_SLA, 'mips64-be-r6', MIPS64BE_SHA),
    'mips64-le-r6': ('MIPS:LE:64:R6', MIPS64LE_SLA, 'mips64-le-r6', MIPS64LE_SHA),
    'mips64-be-32addr': ('MIPS:BE:64:64-32addr', MIPS64BE_SLA, 'mips64-be-32addr', MIPS64BE_SHA),
    'mips64-le-32addr': ('MIPS:LE:64:64-32addr', MIPS64LE_SLA, 'mips64-le-32addr', MIPS64LE_SHA),
    'mips64-be-micro-32addr': ('MIPS:BE:64:micro64-32addr', MIPS64BE_SLA, 'mips64-be-micro-32addr', MIPS64BE_SHA),
    'mips64-le-micro-32addr': ('MIPS:LE:64:micro64-32addr', MIPS64LE_SLA, 'mips64-le-micro-32addr', MIPS64LE_SHA),
    'mips64-be-r6-32addr': ('MIPS:BE:64:64-32R6addr', MIPS64BE_SLA, 'mips64-be-r6-32addr', MIPS64BE_SHA),
    'mips64-le-r6-32addr': ('MIPS:LE:64:64-32R6addr', MIPS64LE_SLA, 'mips64-le-r6-32addr', MIPS64LE_SHA),
    'ti-msp430': ('TI_MSP430:LE:16:default', TI_MSP430_SLA, 'ti-msp430', TI_MSP430_SHA),
    'ti-msp430x': ('TI_MSP430X:LE:32:default', TI_MSP430X_SLA, 'ti-msp430x', TI_MSP430X_SHA),
    'avr32': ('avr32:BE:32:default', AVR32_SLA, 'avr32', AVR32_SHA),
    'avr8': ('avr8:LE:16:default', AVR8_SLA, 'avr8', AVR8_SHA),
    'avr8-extended': ('avr8:LE:16:extended', AVR8EIND_SLA, 'avr8-extended', AVR8EIND_SHA),
    'avr8-atmega256': ('avr8:LE:16:atmega256', AVR8EIND_SLA, 'avr8-atmega256', AVR8EIND_SHA),
    'avr8-xmega': ('avr8:LE:24:xmega', AVR8XMEGA_SLA, 'avr8-xmega', AVR8XMEGA_SHA),
    'pic12c5xx': ('PIC-12:LE:16:PIC-12C5xx', PIC12C5XX_SLA, 'pic12c5xx', PIC12C5XX_SHA),
    'pic16': ('PIC-16:LE:16:PIC-16', PIC16_SLA, 'pic16', PIC16_SHA),
    'pic16c5x': ('PIC-16:LE:16:PIC-16C5x', PIC16C5X_SLA, 'pic16c5x', PIC16C5X_SHA),
    'pic16f': ('PIC-16:LE:16:PIC-16F', PIC16F_SLA, 'pic16f', PIC16F_SHA),
    'pic17c7xx': ('PIC-17:LE:16:PIC-17C7xx', PIC17C7XX_SLA, 'pic17c7xx', PIC17C7XX_SHA),
    'pic18': ('PIC-18:LE:24:PIC-18', PIC18_SLA, 'pic18', PIC18_SHA),
    'pic24e': ('PIC-24E:LE:24:default', PIC24E_SLA, 'pic24e', PIC24E_SHA),
    'pic24f': ('PIC-24F:LE:24:default', PIC24F_SLA, 'pic24f', PIC24F_SHA),
    'pic24h': ('PIC-24H:LE:24:default', PIC24H_SLA, 'pic24h', PIC24H_SHA),
    'dspic30f': ('dsPIC30F:LE:24:default', DSPIC30F_SLA, 'dspic30f', DSPIC30F_SHA),
    'dspic33f': ('dsPIC33F:LE:24:default', DSPIC33F_SLA, 'dspic33f', DSPIC33F_SHA),
    'dspic33e': ('dsPIC33E:LE:24:default', DSPIC33E_SLA, 'dspic33e', DSPIC33E_SHA),
    'dspic33c': ('dsPIC33C:LE:24:default', DSPIC33C_SLA, 'dspic33c', DSPIC33C_SHA),
    '6502': ('6502:LE:16:default', M6502_SLA, '6502', M6502_SHA),
    '65c02': ('65C02:LE:16:default', M65C02_SLA, '65c02', M65C02_SHA),
    '68000': ('68000:BE:32:default', M68040_SLA, '68000', M68040_SHA),
    '68030': ('68000:BE:32:MC68030', M68030_SLA, '68030', M68030_SHA),
    '68020': ('68000:BE:32:MC68020', M68020_SLA, '68020', M68020_SHA),
    'coldfire': ('68000:BE:32:Coldfire', COLDFIRE_SLA, 'coldfire', COLDFIRE_SHA),
    'cpu32': ('68000:BE:32:CPU32', CPU32_SLA, 'cpu32', CPU32_SHA),
    '8048': ('8048:LE:16:default', I8048_SLA, '8048', I8048_SHA),
    '8051': ('8051:BE:16:default', I8051_SLA, '8051', I8051_SHA),
    '80251': ('80251:BE:24:default', I80251_SLA, '80251', I80251_SHA),
    '80390': ('80390:BE:24:default', I80390_SLA, '80390', I80390_SHA),
    'mx51': ('8051:BE:24:mx51', MX51_SLA, 'mx51', MX51_SHA),
    'cip51': ('8051:BE:24:cip-51', CIP51_SLA, 'cip51', CIP51_SHA),
    '8085': ('8085:LE:16:default', I8085_SLA, '8085', I8085_SHA),
    'bpf': ('BPF:LE:32:default', BPF_SLA, 'bpf', BPF_SHA),
    'cp1600': ('CP1600:BE:16:default', CP1600_SLA, 'cp1600', CP1600_SHA),
    'cr16c': ('CR16C:LE:16:default', CR16C_SLA, 'cr16c', CR16C_SHA),
    'data-le': ('DATA:LE:64:default', DATA_LE_SLA, 'data', DATA_LE_SHA),
    'data-be': ('DATA:BE:64:default', DATA_BE_SLA, 'data', DATA_BE_SHA),
    'dalvik': ('Dalvik:LE:32:default', DALVIK_BASE_SLA, 'dalvik', DALVIK_BASE_SHA),
    'dalvik-dex-base': ('Dalvik:LE:32:DEX_Base', DALVIK_BASE_SLA, 'dalvik', DALVIK_BASE_SHA),
    'dalvik-dex-kitkat': ('Dalvik:LE:32:DEX_KitKat', DALVIK_DEX_KITKAT_SLA, 'dalvik-dex-kitkat', DALVIK_DEX_KITKAT_SHA),
    'dalvik-odex-kitkat': ('Dalvik:LE:32:ODEX_KitKat', DALVIK_ODEX_KITKAT_SLA, 'dalvik-odex-kitkat', DALVIK_ODEX_KITKAT_SHA),
    'dalvik-dex-lollipop': ('Dalvik:LE:32:DEX_Lollipop', DALVIK_DEX_LOLLIPOP_SLA, 'dalvik-dex-kitkat', DALVIK_DEX_KITKAT_SHA),
    'dalvik-marshmallow': ('Dalvik:LE:32:Marshmallow', DALVIK_DEX_MARSHMALLOW_SLA, 'dalvik-marshmallow', DALVIK_DEX_MARSHMALLOW_SHA),
    'dalvik-dex-nougat': ('Dalvik:LE:32:DEX_Nougat', DALVIK_DEX_NOUGAT_SLA, 'dalvik-dex-nougat', DALVIK_DEX_NOUGAT_SHA),
    'dalvik-dex-oreo': ('Dalvik:LE:32:DEX_Oreo', DALVIK_DEX_OREO_SLA, 'dalvik-dex-oreo', DALVIK_DEX_OREO_SHA),
    'dalvik-dex-pie': ('Dalvik:LE:32:DEX_Pie', DALVIK_DEX_PIE_SLA, 'dalvik-dex-pie', DALVIK_DEX_PIE_SHA),
    'dalvik-dex-android10': ('Dalvik:LE:32:DEX_Android10', DALVIK_DEX_ANDROID10_SLA, 'dalvik-dex-pie', DALVIK_DEX_PIE_SHA),
    'dalvik-dex-android11': ('Dalvik:LE:32:DEX_Android11', DALVIK_DEX_ANDROID11_SLA, 'dalvik-dex-pie', DALVIK_DEX_PIE_SHA),
    'dalvik-dex-android12': ('Dalvik:LE:32:DEX_Android12', DALVIK_DEX_ANDROID12_SLA, 'dalvik-dex-android12', DALVIK_DEX_ANDROID12_SHA),
    'dalvik-dex-android13': ('Dalvik:LE:32:DEX_Android13', DALVIK_DEX_ANDROID12_SLA, 'dalvik-dex-android12', DALVIK_DEX_ANDROID12_SHA),
    'hc05': ('HC05:BE:16:default', HC05_SLA, 'hc05', HC05_SHA),
    'hc05-m68hc05tb': ('HC05:BE:16:M68HC05TB', HC05_SLA, 'hc05', HC05_SHA),
    'hc08': ('HC08:BE:16:default', HC08_SLA, 'hc08', HC08_SHA),
    'hc08-mc68hc908qy4': ('HC08:BE:16:MC68HC908QY4', HC08_SLA, 'hc08', HC08_SHA),
    'hcs08': ('HCS08:BE:16:default', HCS08_SLA, 'hcs08', HCS08_SHA),
    'hcs08-mc9s08gb60': ('HCS08:BE:16:MC9S08GB60', HCS08_SLA, 'hcs08', HCS08_SHA),
    'hc12': ('HC-12:BE:16:default', HC12_SLA, 'hc12', HC12_SHA),
    'hcs12': ('HCS-12:BE:24:default', HCS12_SLA, 'hcs12', HCS12_SHA),
    'hcs12x': ('HCS-12X:BE:24:default', HCS12X_SLA, 'hcs12x', HCS12X_SHA),
    'hcs12-legacy': ('HCS12:BE:24:default', HCS12X_SLA, 'hcs12x', HCS12X_SHA),
    'hexagon': ('Hexagon:LE:32:default', HEXAGON_SLA, 'hexagon', HEXAGON_SHA),
    'jvm': ('JVM:BE:32:default', JVM_SLA, 'jvm', JVM_SHA),
    'loongarch32-ilp32f': ('Loongarch:LE:32:ilp32f', LOONGARCH32_F32_SLA, 'loongarch32-ilp32f', LOONGARCH32_F32_SHA),
    'loongarch32-ilp32d': ('Loongarch:LE:32:ilp32d', LOONGARCH32_F64_SLA, 'loongarch32-ilp32d', LOONGARCH32_F64_SHA),
    'loongarch64-lp64f': ('Loongarch:LE:64:lp64f', LOONGARCH64_F32_SLA, 'loongarch64-lp64f', LOONGARCH64_F32_SHA),
    'loongarch64-lp64d': ('Loongarch:LE:64:lp64d', LOONGARCH64_F64_SLA, 'loongarch64-lp64d', LOONGARCH64_F64_SHA),
    'm16c60': ('M16C/60:LE:16:default', M16C_60_SLA, 'm16c60', M16C_60_SHA),
    'm16c80': ('M16C/80:LE:16:default', M16C_80_SLA, 'm16c80', M16C_80_SHA),
    'm8c': ('M8C:BE:16:default', M8C_SLA, 'm8c', M8C_SHA),
    '6805': ('6805:BE:16:default', M6805_SLA, '6805', M6805_SHA),
    '6809': ('6809:BE:16:default', M6809_SLA, '6809', M6809_SHA),
    'h6309': ('H6309:BE:16:default', H6309_SLA, 'h6309', H6309_SHA),
    'mcs96': ('MCS96:LE:16:default', MCS96_SLA, 'mcs96', MCS96_SHA),
    'nds32-be': ('NDS32:BE:32:default', NDS32_BE_SLA, 'nds32-be', NDS32_BE_SHA),
    'nds32-le': ('NDS32:LE:32:default', NDS32_LE_SLA, 'nds32-le', NDS32_LE_SHA),
    'pa-risc': ('pa-risc:BE:32:default', PA_RISC_SLA, 'pa-risc', PA_RISC_SHA),
    'sparc32': ('sparc:BE:32:default', SPARC32_SLA, 'sparc32', SPARC32_SHA),
    'sparc64': ('sparc:BE:64:default', SPARC64_SLA, 'sparc64', SPARC64_SHA),
    'sh-1': ('SuperH:BE:32:SH-1', SH1_SLA, 'sh-1', SH1_SHA),
    'sh-2': ('SuperH:BE:32:SH-2', SH2_SLA, 'sh-2', SH2_SHA),
    'sh-2a': ('SuperH:BE:32:SH-2A', SH2A_SLA, 'sh-2a', SH2A_SHA),
    'superh4-be': ('SuperH4:BE:32:default', SUPERH4_BE_SLA, 'superh4-be', SUPERH4_BE_SHA),
    'superh4-le': ('SuperH4:LE:32:default', SUPERH4_LE_SLA, 'superh4-le', SUPERH4_LE_SHA),
    'ebpf-be': ('eBPF:BE:64:default', EBPF_BE_SLA, 'ebpf-be', EBPF_BE_SHA),
    'ebpf-le': ('eBPF:LE:64:default', EBPF_LE_SLA, 'ebpf-le', EBPF_LE_SHA),
    'v850': ('V850:LE:32:default', V850_SLA, 'v850', V850_SHA),
    'v850e3v5': ('V850:LE:32:v850e3v5', V850E3_SLA, 'v850e3v5', V850E3_SHA),
    'xtensa-be': ('Xtensa:BE:32:default', XTENSA_BE_SLA, 'xtensa-be', XTENSA_BE_SHA),
    'xtensa-le': ('Xtensa:LE:32:default', XTENSA_LE_SLA, 'xtensa-le', XTENSA_LE_SHA),
    'z80': ('z80:LE:16:default', Z80_SLA, 'z80', Z80_SHA),
    'z8401x': ('z8401x:LE:16:default', Z80_SLA, 'z8401x', Z80_SHA),
    'z180': ('z180:LE:16:default', Z180_SLA, 'z180', Z180_SHA),
    'z182': ('z182:LE:16:default', Z180_SLA, 'z182', Z180_SHA),
    'tricore': ('tricore:LE:32:default', TRICORE_SLA, 'tricore', TRICORE_SHA),
    'tricore-tc172x': ('tricore:LE:32:tc172x', TRICORE_SLA, 'tricore-tc172x', TRICORE_SHA),
    'tricore-tc176x': ('tricore:LE:32:tc176x', TRICORE_SLA, 'tricore-tc176x', TRICORE_SHA),
    'tricore-tc29x': ('tricore:LE:32:tc29x', TRICORE_SLA, 'tricore-tc29x', TRICORE_SHA),
    'toy-be-32': ('Toy:BE:32:default', TOY_BE_SLA, 'toy-be-32', TOY_BE_SHA),
    'toy-be-32-posstack': ('Toy:BE:32:posStack', TOY_BE_POS_STACK_SLA, 'toy-be-32-posstack', TOY_BE_POS_STACK_SHA),
    'toy-le-32': ('Toy:LE:32:default', TOY_LE_SLA, 'toy-le-32', TOY_LE_SHA),
    'toy-be-32-wordsize2': ('Toy:BE:32:wordSize2', TOY_WSZ_BE_SLA, 'toy-be-32-wordsize2', TOY_WSZ_BE_SHA),
    'toy-le-32-wordsize2': ('Toy:LE:32:wordSize2', TOY_WSZ_LE_SLA, 'toy-le-32-wordsize2', TOY_WSZ_LE_SHA),
    'toy-be-64': ('Toy:BE:64:default', TOY64_BE_SLA, 'toy-be-64', TOY64_BE_SHA),
    'toy-be-64-harvard': ('Toy:BE:64:harvard', TOY64_BE_HARVARD_SLA, 'toy-be-64-harvard', TOY64_BE_HARVARD_SHA),
    'toy-be-64-harvard-rev': ('Toy:BE:64:harvard_rev', TOY64_BE_HARVARD_REV_SLA, 'toy-be-64-harvard-rev', TOY64_BE_HARVARD_REV_SHA),
    'toy-le-64': ('Toy:LE:64:default', TOY64_LE_SLA, 'toy-le-64', TOY64_LE_SHA),
    'toy-be-32-builder': ('Toy:BE:32:builder', TOY_BUILDER_BE_SLA, 'toy-be-32-builder', TOY_BUILDER_BE_SHA),
    'toy-le-32-builder': ('Toy:LE:32:builder', TOY_BUILDER_LE_SLA, 'toy-le-32-builder', TOY_BUILDER_LE_SHA),
    'toy-be-32-builder-align2': ('Toy:BE:32:builder.align2', TOY_BUILDER_BE_ALIGN2_SLA, 'toy-be-32-builder-align2', TOY_BUILDER_BE_ALIGN2_SHA),
    'toy-le-32-builder-align2': ('Toy:LE:32:builder.align2', TOY_BUILDER_LE_ALIGN2_SLA, 'toy-le-32-builder-align2', TOY_BUILDER_LE_ALIGN2_SHA),
}


def generated(seed, prefixes, modrm, count, random_prefixes):
    rng = random.Random(seed)
    for prefix in prefixes:
        for mod in modrm:
            for opcode in range(256):
                yield (bytes.fromhex(prefix) + bytes([opcode, mod]) + rng.randbytes(16))[:16]
    for _ in range(count):
        prefix = bytes.fromhex(rng.choice(random_prefixes)) if random_prefixes else b''
        yield (prefix + rng.randbytes(16))[:16]


def mips_words(order):
    rng = random.Random(645342)
    for high in range(65536):
        word = high << 16 | rng.randrange(65536)
        # Give delayed transfers a valid nontrivial slot (li, lw, sw or addu).
        slot = rng.choice([0x24020001, 0x8c420004, 0xac820004, 0x00431021])
        yield word.to_bytes(4, order) + slot.to_bytes(4, order) + bytes(8)


def mips16e_halfwords(order):
    rng = random.Random(161616)
    for first in range(65536):
        # Provide a valid MIPS16e delay slot (nop, li, or PC-relative addiu for ext_delay).
        slot = rng.choice([0x6500, 0x6c2a, 0x0801])
        # 2-byte delayed transfers (jr, jalr) place the slot in the second halfword.
        second = slot if (first & 0xf89f) == 0xe800 else rng.randrange(65536)
        yield first.to_bytes(2, order) + second.to_bytes(2, order) + slot.to_bytes(2, order) + bytes(10)


def batches(arch, root):
    if arch.startswith('powerpc'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'powerpc32': 'adfc69076b85625f74909fcc2610e41c0a5c0327923a79cf48702fed973352d4',
            'powerpc32-le': '134e66a857d59b8a263e8a6c8a162f892bfe8f395b203f950dd7d6b5f422c943',
            'powerpc32-be-4xx': 'ff8b97f64c15178196914a7f71213be874f6d964d42d52519c76d5beee195613',
            'powerpc32-le-4xx': '1174bee78a1d42f655ac66605b1d3c540c40d34b18917179b0cb4c717eb64e79',
            'powerpc32-be-mpc8270': 'f88beda24323ff46d1b8fc374b6c78928e47d414a58400bf98ea7ba55622c93e',
            'powerpc32-be-quicc': 'f88beda24323ff46d1b8fc374b6c78928e47d414a58400bf98ea7ba55622c93e',
            'powerpc32-le-quicc': '40daa246d387dedd706ee28700eb930df336b101bd6a46657829287c40e5b1b8',
            'powerpc32-be-e500': 'd21bbc93250e4296435c6ca3621bb5429bb74ae85c8f7386bd9b881bf4bc9dde',
            'powerpc32-le-e500': 'ed97b53e93f3673857d9dc7670098d876b8071d66715f664e149c95f72a28349',
            'powerpc32-be-e500mc': 'e721c5c0bba5f405803137ee8cef8ca94c89a24162f20357fc7f5e0542e90484',
            'powerpc32-le-e500mc': 'a519ae50a342e6386fcd9f5b86989f5f71a16deaf3ab39e1ea82470d4a6e9d92',
            'powerpc64': '51fd63f4d648c6572e5234c1ae6646c5690f329326eb76bb836736bb36f2ca1a',
            'powerpc64-le': '9551db70eb1ce22888249cca0fa830514aa28fe8b9cd8ba2f882350628e3ecbe',
            'powerpc64-be-32addr': '035dc3ed194988aef0c665b55e760aeed17e07cf7b0548c36fca3a4b59a2f486',
            'powerpc64-le-32addr': 'a55a394c2cda8d18c00788b7d39c72c7f2d172bedf0efd7839b1e692af619e0e',
            'powerpc64-be-a2-32addr': '00a002561af10943a74d970498c17b6b4c6297869bcdc7f34d9c45a5df86cb29',
            'powerpc64-le-a2-32addr': 'e23bf1d99e64921135aefe81cc5a2112d3ed33cf5389d333701cfc4e5bf84f8b',
            'powerpc64-be-a2alt': 'c344e3471872bc4aab28e23c5ff468a16c3be94a6857da14fa5a1f525a061882',
            'powerpc64-le-a2alt': '82a11d441b3fafc78cbe69f23b7072106553a31fbd2c0f6faf4eaa26bd13819d',
            'powerpc64-be-a2alt-32addr': 'c344e3471872bc4aab28e23c5ff468a16c3be94a6857da14fa5a1f525a061882',
            'powerpc64-le-a2alt-32addr': '82a11d441b3fafc78cbe69f23b7072106553a31fbd2c0f6faf4eaa26bd13819d',
            'powerpc64-be-vle-32addr': '00a002561af10943a74d970498c17b6b4c6297869bcdc7f34d9c45a5df86cb29',
            'powerpc64-be-vlealt-32addr': 'c344e3471872bc4aab28e23c5ff468a16c3be94a6857da14fa5a1f525a061882',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        is64 = arch.startswith('powerpc64')
        order = 'little' if '-le' in arch else 'big'
        rng = random.Random(6464 if is64 else 3232)
        digest = {
            (False, 'big'): '218dfdd2301d785b0af67b903dce8eea3c939b3272714f04db91a48b50417644',
            (False, 'little'): '8a7803e5a27de5f7b1cb7c1cfa24ea56337aaa48f88a1114361c5e0866bc3541',
            (True, 'big'): '9839d80562b30c6eee9da0e5e8915aaab28502251c965bbeceb8f4bcd2bb7f3a',
            (True, 'little'): 'b2e13f08fcd843d3e3e6749f485e1219c4719978188c1f0a18209267c403851a',
        }[(is64, order)]
        yield 'encodings', digest, (
            (((i & 0x3f) << 26) | rng.getrandbits(26)).to_bytes(4, order) + bytes(12)
            for i in range(65536))
        return
    if arch.startswith('mips'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'mips32-be': 'dc1d032a39eef98bc2e47a87dc69d87ca53ca8d4a7184876593e3b5b6a0d09d1',
            'mips32-le': '0c194c86bb271e01ec80c9b0fdccbaabe0f9f7acad2bf78414319c7c6e0526c0',
            'mips32-be-16e': '0b58de381943c22c108d3bf70a18147a6a0f35639bb544cb748c32866ebab635',
            'mips32-le-16e': 'ef91759c951364cd961788745d109746c6b246a2983546256ef6204ec5ee0e91',
            'mips32-be-r6': '395f48f12d077b2978a7ddc36e760eff5cd28705e2368129f95aefb97b9c5905',
            'mips32-le-r6': '1325bbefd8d20fc92c1ffddb1b57a48e358eb6808dc284ae65f274e1aa70f3c4',
            'mips32-be-micro': '3b2e549a32b3bb30b17943bc1275e91aec4c5ae89f71a6fddc921e9afcdfd633',
            'mips32-le-micro': '31e2f718d23209e2ac9ac71106434fe01b147e0cc960d1ca2af3a13e188dd706',
            'mips64-be': '07a9fa4d896367c8d2c7d2b0e83afcc912d070eef12cfa3456652aee5250e7a4',
            'mips64-le': '111e514b10b00aa59efd14327b19a13ebce9782d035441ad14b60c7045aa0fe7',
            'mips64-be-16e': '0b58de381943c22c108d3bf70a18147a6a0f35639bb544cb748c32866ebab635',
            'mips64-le-16e': 'ef91759c951364cd961788745d109746c6b246a2983546256ef6204ec5ee0e91',
            'mips64-be-micro': '551377c5c4670a49668a00ecc3f6299f3bc641c573c97d9f005bbbb3c002834e',
            'mips64-le-micro': '401bec2b3ef1a28ba3d4e47ca0d405e95b8a265d7def90592edb09141c38ed41',
            'mips64-be-r6': '08ca05a89303a5361b7d775a61b7a0e044fe75d7b1d64b365b613540dea9af45',
            'mips64-le-r6': 'd017bec41aeb4521b3a630a7495897abead1936e1821e0de4b74104070075143',
            'mips64-be-32addr': '07a9fa4d896367c8d2c7d2b0e83afcc912d070eef12cfa3456652aee5250e7a4',
            'mips64-le-32addr': '111e514b10b00aa59efd14327b19a13ebce9782d035441ad14b60c7045aa0fe7',
            'mips64-be-micro-32addr': '551377c5c4670a49668a00ecc3f6299f3bc641c573c97d9f005bbbb3c002834e',
            'mips64-le-micro-32addr': '401bec2b3ef1a28ba3d4e47ca0d405e95b8a265d7def90592edb09141c38ed41',
            'mips64-be-r6-32addr': '08ca05a89303a5361b7d775a61b7a0e044fe75d7b1d64b365b613540dea9af45',
            'mips64-le-r6-32addr': 'd017bec41aeb4521b3a630a7495897abead1936e1821e0de4b74104070075143',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        big = '-be' in arch
        order = 'big' if big else 'little'
        if arch.endswith('-16e'):
            digest = ('a5e61c732360463b6338bd1959ac43c338dd38882dffc03998c253665980e2b5' if big else
                      'e190472b1daef4b387d0e5a2a87b0717515ef48eaf082b1822c1e36196044e81')
            yield 'halfwords', digest, mips16e_halfwords(order)
        else:
            digest = ('536bbe8496af68ac63301a37234ce9976734e41cbd5c105c88cb636879c3c056' if big else
                      'a0f6c850e32313e23b5c3bca78f60dc4001a514eafc9e03a9b3246668171b55d')
            yield 'encodings', digest, mips_words(order)
        return
    if arch in ('arm32', 'thumb') or arch.startswith('arm-'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'arm32': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'thumb': '6d7cdd9bbd0fbedecb9ead57579f01297509b3140976b8b0dc102ed22dce1072',
            'arm-v8-be': 'e0ca3cab79dbc769bc64766efcce56b193b4ff352312d90a25339b856b49e31d',
            'arm-v8t-be': 'f1bc842a9448c16ccc9df220ceacc4d9e9330e1e28253d0126c74536f9abd2d5',
            'arm-v8-lebe': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'arm-v8m-le': 'e0ecc445b19e1192282a77b23facec134aeff15db90c18e351224a503b57c079',
            'arm-v8m-be': 'ce38c251a99b4df84800fc392a402099ac58fc86ba14131b3aea7b31ec51b4c8',
            'arm-v7-le': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'arm-v7-be': 'e0ca3cab79dbc769bc64766efcce56b193b4ff352312d90a25339b856b49e31d',
            'arm-v7-lebe': '9b457a5877bad75dc09d64359c6a1d99fcd94de2705e20033cbe99156e6c6a5a',
            'arm-cortex-le': '6d7cdd9bbd0fbedecb9ead57579f01297509b3140976b8b0dc102ed22dce1072',
            'arm-cortex-be': 'f1bc842a9448c16ccc9df220ceacc4d9e9330e1e28253d0126c74536f9abd2d5',
            'arm-v6-le': 'e72c8ef3e449fcf7f8000fbe552656408729c4b9d354ef1d24b93d298f190ae4',
            'arm-v6-be': '862d7aaa0dd74081bf2a9657b8a4926e227233fa0d138726a9a4d5e6c0af9940',
            'arm-v5t-le': '4068889c8dcaa73e05a4682a50242076742b311f6e7be6cbffcfff29ecffd4d1',
            'arm-v5t-be': '25fd1f3fc5b2220e74c7911d4dd3d4cbe9be3356016d09f6e0d01117b98d429a',
            'arm-v5-le': '9a7de759926475edbe02b0dd564f2c7479763aa3cadd32be916f67d47e81b65a',
            'arm-v5-be': '252a34e47d4f002910693ed8f6e0577eb9d6dfcb6c439da6121b59560339609f',
            'arm-v4t-le': 'aee657d68bff438a9f8c0923ffbcf216a6e563d4607d68a40fa0e7c0b79a2c9d',
            'arm-v4t-be': '221eb0b391ae0bea7eb3cf6973c96bc39d2e56930c1defc4bf1e217e9670c3fb',
            'arm-v4-le': 'ff7762a1ca5ff6e90294aac1769a5efb8bd4396808c97d51136b21a87afed328',
            'arm-v4-be': '4a05fd7a25f863dc6546c640889eb8e1fd91fd6a8a76df3df6e5a45270c54238',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        big = arch.endswith('-be')
        thumb = arch in ('thumb', 'arm-v8t-be', 'arm-cortex-le', 'arm-cortex-be', 'arm-v8m-le', 'arm-v8m-be')
        order = 'big' if big else 'little'
        rng = random.Random(320)
        if not thumb:
            digest = ('1f331c2fcd18b86d6c8c77d6c889ae356908ecc1078850a3ac9c55d821125ed4' if big else
                      '2dd0d1a65062339d0cd1ee77cff395043945bbfb919053daa1fe7b51669af25d')
            yield 'encodings', digest, (
                (i << 16 | rng.randrange(65536)).to_bytes(4, order) + bytes(12) for i in range(65536))
        else:
            digest = ('1f331c2fcd18b86d6c8c77d6c889ae356908ecc1078850a3ac9c55d821125ed4' if big else
                      'cf8285615b37f19435d5152da2ffe8d1b519c5bbf4da36516c5f83aa70d8863e')
            yield 'halfwords', digest, (
                i.to_bytes(2, order) + rng.randrange(65536).to_bytes(2, order) + bytes(12)
                for i in range(65536))
            rng = random.Random(321)
            digest = ('99f223e271f2891ac39e1c90a8546ca8a0ef59cfae2f1cc387afa8efbac9f37c' if big else
                      '46005271322b96da0b3244e8960da7e74fd6c908dcc1da9b01b784de7da30a97')
            yield 'wide', digest, (
                rng.randrange(0xe800, 65536).to_bytes(2, order) + i.to_bytes(2, order) + bytes(12)
                for i in range(65536))
        return
    if arch.startswith('aarch64'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = (
            '098753b1b2ec06f711cd947b733bfe3ea2fc90701b18adc74dbf060956612a80'
            if arch == 'aarch64-apple' else
            '24b5ecdf14df4a49d2d02823d231ce3a0431d00b2945e748d597f0c35df316c0'
        )
        yield 'examples', digest, (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(640)
        yield 'encodings', 'f3d31e2f28b04039da8307c5a9a640332a6a63c278662f10ac91492a40a8ad62', (
            (i << 16 | rng.randrange(65536)).to_bytes(4, 'little') + bytes(12) for i in range(65536))
        patterns = root / 'patterns.bin'
        subprocess.run(['cargo', 'test', '--offline', '--lib', 'aarch64_patterns', '--', '--ignored'],
                       cwd=ROOT, check=True,
                       env=dict(os.environ, FERRODORA_ARCH=arch, FERRODORA_PATTERNS=str(patterns)))
        pat_digest = (
            '3dc2d4e89615b2d9ee12be2362f43847236b29927fd216a52037bf303bf9b50f'
            if arch == 'aarch64-apple' else
            '933f379373a0b38ff469007eea5b2befb7fbf712d846057b0fd88b01c39eebaf'
        )
        yield 'patterns', pat_digest, (patterns.read_bytes(),)
        return
    if arch.startswith('riscv'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        is32 = arch.startswith('riscv32')
        if arch == 'riscv32-andestar-v5':
            digest = 'e260174f83da8c3a04655bda1e599b697bbdf2d90b6a84e3912acd43ad5b26b6'
        elif is32:
            digest = '369b5b240dd38bc2e17436050ef17cf462a2ce00c755301448763401f5dd2276'
        else:
            digest = 'bc2e03c17337b46cc994fc06bcf38f7d54b18e4660d742c482a95fbf1cafe33c'
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(320032 if is32 else 640064)
        digest = ('54e56973ee2698349dfabbc47336e2d82a7db776ac8ef3df87c42c71c52f7bf1'
                  if is32 else
                  '508b38189f6478b69e0b749b1535ae9e2866400ceb6da4165b288e00c122eff3')
        yield 'parcels', digest, (
            i.to_bytes(2, 'little') + rng.randbytes(14) for i in range(65536))
        # csrrw a0,csr,a1 exercises all CSR indices, including named aliases.
        yield 'csrs', '53ee855e5faabb3c66c4e1ac136948feb2475934a0567e3e519a4f24f4d130c1', (
            (i << 20 | 0x59573).to_bytes(4, 'little') + bytes(12) for i in range(4096))
        return
    if arch.startswith('ti-msp430'):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            'ti-msp430': 'f71faa454fa55104c52bd63194632a3ed402efbb138772f340e20bf43d2d0540',
            'ti-msp430x': '7b358be3e1ff204872385b2d1ee55b8dbae9c663e2a96366aac9ad86729172b6',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        if arch == 'ti-msp430':
            rng = random.Random(430)
            yield 'words', '23c14ccb5b7586811afdadf9178f2dae51ffffd5105782a99e42dd419854d0e4', (
                ((i * 17) & 0xffff).to_bytes(2, 'little') + rng.randbytes(14) for i in range(3840))
        else:
            rng = random.Random(4300)
            yield 'words', 'b7cc5aa28f1545c312e88d87251ee23d6b9e9be4c964d8b2818092a9e87003e9', (
                i.to_bytes(2, 'little') + rng.randbytes(14) for i in range(65536))
            rng = random.Random(4301)
            yield 'ext', '1a0b4c0369eacbd4f09716ebf719dea7ace6c85e7a8a89dd2810e5aa3ee20cf0', (
                (0x1800 | rng.randrange(0x800)).to_bytes(2, 'little') + rng.randbytes(14)
                for _ in range(16384))
        return
    if arch.startswith('avr'):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            'avr32': 'e6992e407109b54bc75d1a420f7b58b3ce6728ca081c8f5c45fc0a7627befb65',
            'avr8': '5fd97a3d72ead094cfbbebebaa988a7f6c868465f5b9d56b606f74913d5bf8a2',
            'avr8-extended': '69297b49cb96e5254664a128fc0c637e1c12582bc6784d21b633d3fceb602878',
            'avr8-atmega256': '69297b49cb96e5254664a128fc0c637e1c12582bc6784d21b633d3fceb602878',
            'avr8-xmega': '53b8aeec1fb0c51fcc03dadf240cc0d374905a81b642e5a2a71ea85d43ffab00',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        if arch == 'avr32':
            rng = random.Random(3200)
            yield 'words', 'ef328c75292ec1b5aa5f199cd8a50d01c1bfc0f49524f2b33411c2e2709945e6', (
                i.to_bytes(2, 'big') + rng.randbytes(14) for i in range(65536))
        elif arch == 'avr8':
            rng = random.Random(800)
            yield 'words', '6905afcb4ede30861e49fe6e6a74f8e4a83cf98b6ab8a282ed071cf04f33f92f', (
                ((i * 17) & 0xffff).to_bytes(2, 'little') + rng.randbytes(14) for i in range(7680))
        else:
            rng = random.Random(8000)
            yield 'words', '9735783147e7b9e2d16792d7d378e3534878e205125b8c69a391c67e3a99f4ab', (
                i.to_bytes(2, 'little') + rng.randbytes(14) for i in range(65536))
        return
    if arch.startswith(('pic', 'dspic')):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            'pic12c5xx': '924787571bb04fd2c28eb7f59019d21885e23f600ea18e5d137ae98ad993d526',
            'pic16': '808e0619667c0232b05bb715c3f572f89f16f978beb1c12b790e62f46e24a766',
            'pic16c5x': 'db78cb91cef50c1cfb194a9f14d75e12b85f5bca30c5d62428076550cba46fa5',
            'pic16f': '00e265208c3b84d8fd661bb83ea50da31c7e56321b73afabf793fe2d90701bf4',
            'pic17c7xx': '08dcf3449c1019517adee0a62f907ff00b33b5b06335cb93aaa7e1e46f178e8f',
            'pic18': '792796b5578a49b59d215685e9c8af0300709369ffc4af6d26cf23d560b86c7b',
            'pic24e': 'b16ceb0142d5c3dcbbc481f66bfea71fdadc655718a7f552212c4b25603483f0',
            'pic24f': '53a47746539747117ccf114bd9d01db259bd0bdef13a5ebd84fde40f1644c40b',
            'pic24h': '201f1ca2ff36cf50561f6d4f106ccf16b86e002f7e29e95eff9094487c2eb5c6',
            'dspic30f': 'e155894ec351b5fa13465fda7fe9f272fd995dd37ac2acdf3ffed3a2a49e8cb8',
            'dspic33f': 'dc3ba92d82a20a1731c5f2e2efd59955beab3dfb690735cb34852378c92f3b9b',
            'dspic33e': 'f6c6d2c188481a462adc6de659b916755f31fa6698cd7b40567a633ccef2ee9d',
            'dspic33c': '763f5b6cb98c3a6c3b209cb120d8bfa54a81c81ab9ac7beb9fddaa557c983f50',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        if arch in ('pic12c5xx', 'pic16c5x'):
            yield 'words', '14dd53629d6dc18666a3619fbfb4300c951f302e2c7c6c3a21bac19f5f87ab86', (
                i.to_bytes(2, 'little').ljust(16, b'\0') for i in range(4096))
        elif arch in ('pic16', 'pic16f'):
            rng = random.Random(1600)
            yield 'words', 'b0901d50db2d346e6d1fb27f7fd1132b851b3a032daa72d79536c9967afc67a8', (
                ((i * 17) & 0x3fff).to_bytes(2, 'little') + rng.randbytes(14) for i in range(7680))
        elif arch == 'pic17c7xx':
            rng = random.Random(1700)
            yield 'words', '8e2690d9f8092e990b4e54f3a8e3d41473dcda626f7b41ba454f0049c720957e', (
                ((i * 17) & 0xffff).to_bytes(2, 'little') + rng.randbytes(14) for i in range(7680))
        elif arch == 'pic18':
            rng = random.Random(1800)
            yield 'words', '44ed2e7d20081a9ab6c922e13e681107c83222aa0f3e7ad11fdbf44929381bab', (
                i.to_bytes(2, 'little') + (0xf000 | rng.randrange(0x1000)).to_bytes(2, 'little') + rng.randbytes(12)
                for i in range(65536))
        else:
            rng = random.Random(2400)
            yield 'words', '2b88678050e5bfda211472601604de5a0f20273bedf6b0cb8ef590135e5e8ecc', (
                ((i << 8) | rng.randrange(256)).to_bytes(4, 'little')
                + rng.randrange(0x1000000).to_bytes(4, 'little') + bytes(8)
                for i in range(65536))
        return
    if arch in ('6502', '65c02'):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            '6502': 'e6bb9c9ff465ccf87f833d9dfd41ba1fc8862a976f8a8d235fc8fad345e18c12',
            '65c02': '48ba63e7c66bb09d83fcd01010ee595e6590de24e1cbd87e562371a703e9b98d',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6502)
        yield 'opcodes', '284888edad47b485ac9746cf6c951ca3f4fdd5f34f08dde9f56a70ea2bc2f15b', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(3840))
        return
    if arch in ('68000', '68030', '68020', 'coldfire', 'cpu32'):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            '68000': 'c6325171d3d44b02c367cb7e17efb80fc772f2f294ff44b3b45ae9e68d96370d',
            '68030': 'c6325171d3d44b02c367cb7e17efb80fc772f2f294ff44b3b45ae9e68d96370d',
            '68020': 'c6325171d3d44b02c367cb7e17efb80fc772f2f294ff44b3b45ae9e68d96370d',
            'coldfire': 'c6325171d3d44b02c367cb7e17efb80fc772f2f294ff44b3b45ae9e68d96370d',
            'cpu32': '01d00108d7a8aa3eac0a3baf92328db94137653974ff873b23c4b9d2a4df68b5',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(68000)
        yield 'words', '49e073b9ed316408470fcc3f9b8a4a98d331f93ec7d31a9f15fcc5a8d610c9db', (
            i.to_bytes(2, 'big') + rng.randbytes(14) for i in range(65536))
        return
    if arch == '8048':
        examples = (HERE / 'fixtures/8048.hex').read_text().split()
        yield 'examples', 'e6b9ff9e130ffa2258df77a6f6295d59a0dfea0603788ee6fda128fe57a94cce', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(8048)
        yield 'opcodes', '4b7659bbf8de54841e1abaa6b19a4dee7be00c326d7d70156196fb60461d8b86', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(3840))
        return
    if arch in ('8051', '80251', '80390', 'mx51', 'cip51'):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        ex_digest, seed, op_digest, has_a5 = {
            '8051': ('fb0714c2c2a50e3407352bc5bd27b1962e8e186156b03045cf408efb5a5cd7a3', 8051,
                     '92a4a5fb3a7a0525c458aa627603fe6cac36610b6546ce02e94f1accbdba1843', False),
            '80251': ('412d5bb18f7ee611a7033d967ee1c0be3132295f85ee0e7d69257aa555fb731c', 80251,
                      '67b27476ba530e4f385085f68b04b8f636c3e4e90c2191e0b18ef1ccb5cdd54e', True),
            '80390': ('4e5047a6e4bf7e6eac79b297f960f6fd686b48669fb3bdfa5754aba722aa282b', 80390,
                      '7fae62a00524421fa19d137a64dae44f3c7383ec191ec07716a26144b2c6fce5', False),
            'mx51': ('a170f0b3dc963aaa119327f032faff586465e5e3dd1c465c8f3caf94ece586cf', 5151,
                     'a95692fb9b757c53cc32c21b68571517209b37e1b8b91acbd70533aa69a2a691', True),
            'cip51': ('bc5fa70d4dadb3faa5d2bc40ee9f2b20e0d19dc32b8d619c7ca85f57d6e28be0', 5152,
                      '0991c559930cc97760d6ac79aa6c4ea2f83110a77494a6e21635769b16577a43', False),
        }[arch]
        yield 'examples', ex_digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(seed)
        slots = [bytes([i & 0xff]) + rng.randbytes(15) for i in range(3840)]
        if has_a5:
            slots += [bytes([0xa5, i & 0xff]) + rng.randbytes(14) for i in range(3840)]
        yield 'opcodes', op_digest, slots
        return
    if arch == '8085':
        examples = (HERE / 'fixtures/8085.hex').read_text().split()
        yield 'examples', '9468ce5ac86938ffcd400bc2d377cff660ac29ae300dfbfa389d3d8012742a5d', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(8085)
        yield 'opcodes', 'c090d9567b2c18f6cda65c33cd55194d9799d1d6d33905aef28a8b3f6da8ad59', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(3840))
        return
    if arch == 'bpf':
        examples = (HERE / 'fixtures/bpf.hex').read_text().split()
        yield 'examples', '3a9a0f9cea367192d2ad5e48e3774e64ab1db43ac98bf1cf943a4299c3554d78', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(8901)
        yield 'opcodes', 'f4e9d6aa214d4fa168fa0832c2ba29ca0e8510f4e193183f30a702b3222cc8e8', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(3840))
        return
    if arch == 'cp1600':
        examples = (HERE / 'fixtures/cp1600.hex').read_text().split()
        yield 'examples', 'ca6d00029ae5e41fc1e271259c6b401f527cfa1857845bbd655d1301dc128a69', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(1600)
        yield 'words', '8371005416efde239c4d9196e7a9879a238b6aa8bfa2aa8a25d54dea29500e02', (
            (i & 0x03ff).to_bytes(2, 'big') + rng.randbytes(14) for i in range(4096))
        return
    if arch == 'cr16c':
        examples = (HERE / 'fixtures/cr16c.hex').read_text().split()
        yield 'examples', '77ff370156e248b88672d2f8bcaa68d57e1a999dcfc7d8293af830d7edf1ef5a', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(1616)
        yield 'words', '23577657a3701b8bb916914e113ad0a8a15e25ce7ed7c4925ab00d19462d1522', (
            i.to_bytes(2, 'little') + rng.randbytes(14) for i in range(65536))
        return
    if arch in ('data-le', 'data-be'):
        # The only constructor requires context test=1, which data.pspec never sets.
        examples = (HERE / 'fixtures/data.hex').read_text().split()
        yield 'examples', 'd51c98d77760e2af83618b5d6d06b0d4643a11043f06fddaf1e6e1ffd51fe2da', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6464)
        yield 'bytes', '31c58985d5cfd80cc3dd3319f08b30c0d082d83038fce58273b45cc8007882cf', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(4096))
        return
    if arch.startswith('dalvik'):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            'dalvik': 'c87493a28df58bc522fd17e68788fbfab627ad0bcd0308ed1190e5c66205368e',
            'dalvik-dex-kitkat': '79f2bc3a38576a720e718ba492a0c0d6d617df5d9049a410efaed2220d623345',
            'dalvik-odex-kitkat': 'a521513725cb213a7035c942e7adeba8861a059626035a02cb46f353ddf1da96',
            'dalvik-marshmallow': '9e204d46ddcb23eafc90e78ec1820a9c1d181a9ffd523f591c7da76e0746154a',
            'dalvik-dex-nougat': '6e9c0dafce1d7751e2fe5fd558c83088f9ff8b22ee6b55b599c91c93df7f3871',
            'dalvik-dex-oreo': '75145ad5da775c1599bb63133ab4a3849fa75e53c053240e1fbe930412870727',
            'dalvik-dex-pie': 'c3d37a19ae459ba709576b64c338bb3d871e9c308d7f6eacb33e3affb2b6644f',
            'dalvik-dex-android12': 'a15af7a1384616eab78b1517cccf1e386d19a35812419e55c3b39d2ca6ba7240',
        }[fixture]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(2026)
        yield 'opcodes', 'a777d951f3158400bf65a798b25cb10d989b858716d3924951bbca2be8c97647', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(3840))
        return
    if arch.startswith(('hc05', 'hc08', 'hcs08')):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            'hc05': '0c0d94ab87b752e37ea6b64c407470d64301296b649128ce3d293464ae0b4273',
            'hc08': '75eba97111e2725237ab0d78be4edaeff1d8d15c87a07a45c92170f5b8ec8166',
            'hcs08': '92d4fe4132e6e170afcc91102245154bb0ddc350dd391dd1a9a1cd7ba0e086d5',
        }[fixture]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6805)
        yield 'opcodes', '93a7f9e68161547d60462146e31dad40afefa85de2e3d7cdaaf415b7a89e3d1b', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(2560))
        if not arch.startswith('hc05'):
            rng = random.Random(6808)
            yield 'prefix9e', '7c26e68b0f609686d5aa3e3b0f04487e6c3e4c460c9c63f1e5bb7a64fa65a0eb', (
                bytes([0x9e, i & 0xff]) + rng.randbytes(14) for i in range(2560))
        return
    if arch.startswith(('hc12', 'hcs12')):
        fixture = LANGUAGES[arch][2]
        examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
        digest = {
            'hc12': '6ca6e6e75ded7be6e3213bf0da20835e556fa0466ef95a3ed15acf6051d9c382',
            'hcs12': 'bbc12a205e955ccf38c1a1f36a8f6d77e443aabd789427878bd3aba3dc2f56ee',
            'hcs12x': 'bbc12a205e955ccf38c1a1f36a8f6d77e443aabd789427878bd3aba3dc2f56ee',
        }[fixture]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6812)
        yield 'opcodes', '510c20b3d0f3097fac91aca58bd0f91cbf09b0c3732d4b6a8ea3b5fd994fddff', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(2560))
        rng = random.Random(6818)
        yield 'prefix18', 'ea578c4a79aa1a690aadb361ec8eb995006026a19635400e4bea32236720a147', (
            bytes([0x18, i & 0xff]) + rng.randbytes(14) for i in range(2560))
        return
    if arch == 'hexagon':
        examples = (HERE / 'fixtures/hexagon.hex').read_text().split()
        yield 'examples', '4a7b09cb523ab21a1123fd6ce2aa73b55e1f4be1482fb65c073c13618411ebbd', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6069)
        yield 'iclass', '214e466767e7d17050ddd4b87d850ec41f982ab6a3485e40b9da72cc6fa6ff9c', (
            (((iclass << 28) | (pp << 14) | (rng.getrandbits(32) & ~((0xf << 28) | (3 << 14)))).to_bytes(4, 'little')
             + b'\0' * 12)
            for iclass in range(16) for pp in range(4) for _ in range(64))
        return
    if arch == 'jvm':
        examples = (HERE / 'fixtures/jvm.hex').read_text().split()
        yield 'examples', '6bbda7e2c81c15c9d8860dd584157503ab0a3ff97c658b2648dcf481abeaaeb0', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(0xcafe)
        yield 'opcodes', '08f05ddb6bc31ad3d6d9b572223db802ce0bbd0c4ed1b22c6f4c5e17bf9abe11', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(4096))
        rng = random.Random(0xc4fe)
        yield 'wide', 'f263497b5f5cc833ffb0318dcba98c21f60a34b1ec1fb5b77db03634bcf338bf', (
            bytes([0xc4, i & 0xff]) + rng.randbytes(14) for i in range(256))
        return
    if arch.startswith('loongarch'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'loongarch32-ilp32f': 'd4655a9f3a282eb644820d8f7a57a1595b60f403b40db9703dddb3a997002dda',
            'loongarch32-ilp32d': 'ea336f44c3a917687c8493b2e44289e66bbed7c980693a6145be8ac5fa7eb886',
            'loongarch64-lp64f': 'be6ebe41b1e2e6c270260b0504d420f8daa0e25799e463ef7e10889c2e02067c',
            'loongarch64-lp64d': '8d60dc0a2b66615ff8e27f29a00e813c9ab780210142358640075417bc5e880a',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(3000)
        yield 'opcodes', 'b2f76a32d7f4a6ec7e6208a04b837bfca33212cd0f982b69c694d6ba1c5b782b', (
            (((top << 22) | rng.getrandbits(22)).to_bytes(4, 'little') + b'\0' * 12)
            for top in range(1024) for _ in range(4))
        return
    if arch.startswith('m16c'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'm16c60': 'cf6f4d4dc97fe6d01bd4cea88aa2e8e2cd6fd1f63021b93a9578d60e8dda01e7',
            'm16c80': '7309c991d8e9c8b62763c97e59e8ac85c53d050bf2d8d7d3e8d73d7259807571',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(1660)
        yield 'opcodes', 'fe09b5e4d3e7a37a9b2e38e6d663cc89845a81bb689cb10644b8cf85bde360fa', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(4096))
        return
    if arch == 'm8c':
        examples = (HERE / 'fixtures/m8c.hex').read_text().split()
        yield 'examples', '631a2c199bf46727d13663a8572e2bf3531fc0e126b9b7f5f54d326cdd11e7b7', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(8800)
        yield 'opcodes', '61e2360dc5d0c5143f5f349a01510070f54273657f786e454dd41846b752d099', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(2560))
        return
    if arch in ('6805', '6809', 'h6309'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            '6805': '25b042d6b6c3185849ebf6aea98f89eeead52c9284954290db2731560a0d5018',
            '6809': '12f81b6fa5b0ffacc74025abeb258436472309413e752d0004e82dedc43845fd',
            'h6309': '208d80ae6ff449e57c2f56f31bbceb352774fc3237489f02f3208541c6bc192b',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6805)
        yield 'opcodes', '93a7f9e68161547d60462146e31dad40afefa85de2e3d7cdaaf415b7a89e3d1b', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(2560))
        if arch != '6805':
            rng10 = random.Random(6810)
            yield 'prefix10', '61df9f5781e277f5bd93aca21643c38ace3b45642b4d2d2ef0ead80e0238cb16', (
                bytes([0x10, i & 0xff]) + rng10.randbytes(14) for i in range(2560))
            rng11 = random.Random(6811)
            yield 'prefix11', '8f7835a7f8205f755fff85b76fc36f3dd3ac3473bdd0f16d6b26a138db49c45f', (
                bytes([0x11, i & 0xff]) + rng11.randbytes(14) for i in range(2560))
        return
    if arch == 'mcs96':
        examples = (HERE / 'fixtures/mcs96.hex').read_text().split()
        yield 'examples', '737cdbd04170f4d84fbabe44f163735bf589cacd2f1a7e9b1a18751f6c012cfd', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(8096)
        yield 'opcodes', '1a9c109855f5e5ace4b7095020f66948ee06571ce1c254bed7cc89ff5bba6870', (
            bytes([i & 0xff]) + rng.randbytes(15) for i in range(2560))
        rngfe = random.Random(8097)
        yield 'prefixfe', '44ae35402c0424f5510de6656f47a702e44a574814820593e164020f773ed813', (
            bytes([0xfe, i & 0xff]) + rngfe.randbytes(14) for i in range(2560))
        return
    if arch.startswith('nds32-'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'nds32-be': '30b7556b7bb0e7a96fa84ffc7ff30f7ac45d2562e5b0898fe7afa3f9d71b1cea',
            'nds32-le': '7710a56eb12e75983be9bada07db20a8013afb127c27bba69ef32e69e55c166e',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(3232)
        yield 'opcodes', '9b1c9dd518d6fea0b1b1daacb441a1a3a2dd1641eff88cc14fa15fdaa77d5a96', (
            (((top << 25) | rng.getrandbits(25)).to_bytes(4, 'big') + b'\0' * 12)
            for top in range(128) for _ in range(32))
        return
    if arch == 'pa-risc':
        examples = (HERE / 'fixtures/pa-risc.hex').read_text().split()
        yield 'examples', '08bb78e405a9c1fc1aae0143833db774d7f9f70229ad23e833414a890747533c', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(6464)
        yield 'opcodes', '47cdf49f44aa84d047e1e70aec401a3463ba5714f294856e6d5d677c24102ccc', (
            (((op << 26) | rng.getrandbits(26)).to_bytes(4, 'big') + b'\0' * 12)
            for op in range(64) for _ in range(64))
        return
    if arch in ('sparc32', 'sparc64'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        yield 'examples', '7511497917e359371b336f60c4f99d8ea9f639ed0788e6674002a83ce18bbd94', (
            bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(9009)
        yield 'opcodes', '3dbb5b7ff615e8cc8925455a89edd1ac0e7f653db07050c5495501283a5fbe13', (
            (((op << 30) | (op2 << 22) | rng.getrandbits(22)).to_bytes(4, 'big')
             + b'\x01\x00\x00\x00' + b'\0' * 8)
            for op in range(4) for op2 in range(64) for _ in range(16))
        return
    if arch in ('sh-1', 'sh-2', 'sh-2a'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        digest = {
            'sh-1': '335f9662d9b363a01c3521addeadd13830365aa184233de0b0f85d26a1fe58b1',
            'sh-2': '49b56b4cfbbbb3f6dee868d7530ea2da95c1883c0e4ee4b46cbd198adc007e9b',
            'sh-2a': '2aa3c53bc2257d8da3f4eea788c55a00d7cdf6fab478d22eb933c144ea1542ef',
        }[arch]
        yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(5454)
        yield 'opcodes', 'cb1255161a1e3e89593185d3ab9dfd1481271b9ba86907f1046c121bf28f19e2', (
            (((op << 12) | rng.getrandbits(12)).to_bytes(2, 'big')
             + b'\x00\x09\x00\x09' + b'\0' * 10)
            for op in range(16) for _ in range(256))
        return
    if arch in ('superh4-be', 'superh4-le'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        if arch == 'superh4-be':
            yield 'examples', '35f2e8326f2bfbc3cacb8568e404d104f76b5d192ef640a092cf811dd9a2043c', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(4444)
            yield 'opcodes', '1493fa82a908c171757b3c1104b62896528659d7423c1704bb1a72d344a46c98', (
                (((op << 12) | rng.getrandbits(12)).to_bytes(2, 'big')
                 + b'\x00\x09' + b'\0' * 12)
                for op in range(16) for _ in range(256))
        else:
            yield 'examples', 'fe7ec13d49af13fc5c8fe7b91f8b3f15eeb4a3c2bb08c8c355d482a06759c3db', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(4445)
            yield 'opcodes', '8719147a1f000a54bfc7b61c28f695b486667e004405cafb2ef74b032562afce', (
                (((op << 12) | rng.getrandbits(12)).to_bytes(2, 'little')
                 + b'\x09\x00' + b'\0' * 12)
                for op in range(16) for _ in range(256))
        return
    if arch in ('ebpf-be', 'ebpf-le'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        if arch == 'ebpf-be':
            yield 'examples', '321b393a07df4f37d7257657ff67229bfd7945c67f7542935669f108e7c3377c', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(5001)
            yield 'opcodes', 'feb77687314f260af261441232c30caff2c1fb18d0ac16705b42e99000d8888b', (
                bytes([op, rng.getrandbits(8)]) + rng.getrandbits(112).to_bytes(14, 'little')
                for op in range(256) for _ in range(16))
        else:
            yield 'examples', '3f3afc6de3dcc4cb5571ec62a9b115183e51c4cfaeac32a7bd9d9734a6070125', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(5002)
            yield 'opcodes', '36300bd3ea7d1ee6b30471dfda4e1d952acc1a494edb9051f91c61eafe32b08a', (
                bytes([op, rng.getrandbits(8)]) + rng.getrandbits(112).to_bytes(14, 'little')
                for op in range(256) for _ in range(16))
        return
    if arch in ('v850', 'v850e3v5'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        if arch == 'v850':
            yield 'examples', '0971ffd0e6937f659d696e0dccc6914a0b325255422b8f0084f2238612993fc7', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(5101)
            yield 'opcodes', 'bd7473a456979bdf8f17f4600ef32a041c4c633d2084fcabba366a8cfc59b532', (
                (((op << 5) | (rng.getrandbits(16) & ~0x07e0)).to_bytes(2, 'little')
                 + rng.getrandbits(112).to_bytes(14, 'little'))
                for op in range(64) for _ in range(64))
        else:
            yield 'examples', '3c16ef454d2847751747912568bae13b8101844dd2da22c1e52c00cc782e6a6a', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(5102)
            yield 'opcodes', '5643ef1c730430653a286da6ae98c27d118b55ee810dd92898eb586758b28126', (
                (((op << 5) | (rng.getrandbits(16) & ~0x07e0)).to_bytes(2, 'little')
                 + rng.getrandbits(112).to_bytes(14, 'little'))
                for op in range(64) for _ in range(64))
        return
    if arch in ('xtensa-be', 'xtensa-le'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        if arch == 'xtensa-be':
            yield 'examples', '39a2cf0a0466a9fb826b1b63a64790a4ff05ded2553f25f89499d7097ca982c1', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(5201)
            yield 'opcodes', '9d3a1cd4629707bf7e22349639888e6a281c3a98fb0f741c99addadb00907163', (
                (bytes([op]) + rng.getrandbits(16).to_bytes(2, 'little') + b'\0' * 13)
                for op in range(256) for _ in range(16))
        else:
            yield 'examples', '297f42fc02c8716df923bf8d8e82813b161ddefe5121fff9ba8891a4346ba2bf', (
                bytes.fromhex(s).ljust(16, b'\0') for s in examples)
            rng = random.Random(5202)
            yield 'opcodes', 'c41c0c6be40f6cd4632e2c07a561467b9b4261525be955091e9bb6b42867639b', (
                (bytes([op]) + rng.getrandbits(16).to_bytes(2, 'little') + b'\0' * 13)
                for op in range(256) for _ in range(16))
        return
    if arch in ('z80', 'z8401x', 'z180', 'z182'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        ex_hash, op_hash, seed = {
            'z80': ('56db5fe8bd4016d664e6e692351299f5ecabb5cf4ad21c355a20a0ce7db6ade2',
                    '191cbd693544ad25267439ca813381d645bc3aced15a9949f8a368f002f3fdb5', 5301),
            'z8401x': ('4d3218ad8c3db66ccd878001e35d2025950a2269fe41e09d2843b05c34646b06',
                       'be08e3910dc7b5f50906fac8b90f9f0fbf3c0905158a187234a37900c4070c5b', 5302),
            'z180': ('eb9b7c5faef99d538a2fe74e09d7d152517996599dbb9d5ac3412d0e98255575',
                     '29c86259293a2b941ac6e8ba33cfab8b13a728574192c5048be1eb3cae942967', 5303),
            'z182': ('9df6af265e27b0a72e4b031386ff77bc371689c428e504f83ad73757ef74d9de',
                     '55c99ee21feec3f426af78c1de75fd47ad224d54fa5d4a99319b7be9f652a111', 5304),
        }[arch]
        yield 'examples', ex_hash, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(seed)
        slots = [bytes([op]) + rng.getrandbits(24).to_bytes(3, 'little') + b'\0' * 12 for op in range(256)]
        for pfx in (0xCB, 0xDD, 0xED, 0xFD):
            slots.extend(bytes([pfx, op]) + rng.getrandbits(16).to_bytes(2, 'little') + b'\0' * 12 for op in range(256))
        for pfx in (0xDD, 0xFD):
            slots.extend(bytes([pfx, 0xCB, rng.getrandbits(8), op]) + b'\0' * 12 for op in range(256))
        yield 'opcodes', op_hash, slots
        return
    if arch in ('tricore', 'tricore-tc172x', 'tricore-tc176x', 'tricore-tc29x'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        ex_hash, op_hash, seed = {
            'tricore': ('5aacd18508ff155013fa8dd83a7d393680a36379eea8983aa53a8868c9cb5eda',
                        '7bfe7ac2407b73251cadc52d3c3e859e5b7d38b4cc59f6245746133ba4dc37ee', 5401),
            'tricore-tc172x': ('a6ac1adf58f31d533f7ac79e8478b69b8932718a57a5655897feb694e78d8fd3',
                               'cc62e291326687cf14fb8757f1a1c9ffb71c305f5a5e1ab968b63c9a798b4a33', 5402),
            'tricore-tc176x': ('3a6bf87cba13f5883eef8567bb4995fcde050ddf2f71a950f57978a424abd785',
                               '8406b78649925e62692b899e2da06867aaae04f51f5dda49a8911b20997c9f62', 5403),
            'tricore-tc29x': ('430bd70ff01d73858643041c7c22f4dee1382b418c63693fa4610dc7d84387b3',
                              '339917c7436abffd97798289bee9a85d7589791c6ea36c221a9b4290905816d9', 5404),
        }[arch]
        yield 'examples', ex_hash, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(seed)
        yield 'opcodes', op_hash, (
            (bytes([op]) + rng.getrandbits(24).to_bytes(3, 'little') + b'\0' * 12)
            for op in range(256) for _ in range(16))
        return
    if arch.startswith('toy-'):
        examples = (HERE / f'fixtures/{arch}.hex').read_text().split()
        ex_hash, op_hash, endian, seed = {
            'toy-be-32': ('c259fbfb0b0121b2a8bfcf53372a791e96a3b54c36b0f3282a24dbdb2aa2866b',
                          'eaa7c43b5e80dfefb6f127938956908ae2ed0f9db84d3186466e131f7b910063', 'big', 5501),
            'toy-be-32-posstack': ('6d17f58b7fd3bad18b5b7eb2a29876cfa7da6b35fef5d87140be8300f3d4b864',
                                   '8aa120acf2e6761b12b9bc66bdea8acebc2c4e57314fa07aa4d6041a21359d87', 'big', 5502),
            'toy-le-32': ('8844c1d73e03040d77d11fe986d73c7f9bc7b3a1066016c6c12825c1b3a3e3ab',
                          '7081646b26df6bf6c2ad01d61223294d68361b3d1bbe4d4c96cf72f449bc8d1f', 'little', 5503),
            'toy-be-32-wordsize2': ('12f34f22262bb76203244c2da36af7271501d0e353694fc4a4ad753c012b7a2d',
                                    'a0c098e8fa27ad33c85e25b93a331b7bc562c532ea5dd0ed3c0e37c6e8c95d11', 'big', 5504),
            'toy-le-32-wordsize2': ('c3aa2f973f857438c4e940cb738298c9b768a329e577280484abe87307fa3dba',
                                    'fd5acab6d64c46b9114358206f40c2cc48948116df7485d925717b44c655c47f', 'little', 5505),
            'toy-be-64': ('75871d982e8e48f8dd9c0b3a5874d8177952a4093468cc02006836e6e3c3ab9e',
                          '27f286ccb867f651f43492901a990c387c3439d2c6d79afb1c7fad211e407a85', 'big', 5506),
            'toy-be-64-harvard': ('ee1edb59dc9f9046b9678f59786518a533e3e554cf89f06768475d07139ca68a',
                                  '367d2820d850b8745d961d0c084df0c3141d27eb1226b928cc252ddcb02f1c27', 'big', 5507),
            'toy-be-64-harvard-rev': ('887bd113efe8365ee78a2183bba2781ca9027ab0177c296168f29657ea3cfbaa',
                                      'c981e505cad3f9930d2fc4c5b1ebf82f85f1cda63c912dfeafe8edff1d10df65', 'big', 5508),
            'toy-le-64': ('dc1acc34233724e65ea911565bb110d59e0c0cc2cee0b7f4203f3d4a97df10bc',
                          'efdb8e231dc2fa4974c2c753c8d930777f3fbecd6874f7d552aa683aa1fb86c8', 'little', 5509),
            'toy-be-32-builder': ('ee1012bb5d58c07197d08e5b150250d151a15d33c4f38f8ee72f0bd4573f7645',
                                  '44b2b0133e727f4b383660f1e769dd58227f07ae96e73609ab53e80426318b06', 'big', 5510),
            'toy-le-32-builder': ('a8013d50b982fc9e0e651b39ac684b7e3effd61dcd9d5910dae63443f565900a',
                                  'de5b7a0bd534fa2ee471bbe79a20fc8f0b56111087dca51ccebfbb30884ab673', 'little', 5511),
            'toy-be-32-builder-align2': ('3b284d5babcde4d921955509a26c9d3616d460c67d1d79ef399d01c5ba6c7346',
                                         'c4ffa67984cb0d44dbb9791802fdbdf1734298090c2a9ca8f255e4cfd18c0359', 'big', 5512),
            'toy-le-32-builder-align2': ('669e360a5c3f0db80a522f301b6086459c4c019142a0353cc2d29dd7a262b1b2',
                                         '568f9c69a60f0c095e350414abc4ff0689c589a2c270b50efbad3ad71fc1efe5', 'little', 5513),
        }[arch]
        yield 'examples', ex_hash, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
        rng = random.Random(seed)
        yield 'opcodes', op_hash, (
            (((op << 12) | rng.getrandbits(12)).to_bytes(2, endian) + b'\0' * 14)
            for op in range(16) for _ in range(256))
        return
    fixture = LANGUAGES[arch][2]
    examples = (HERE / f'fixtures/{fixture}.hex').read_text().split()
    digest = {
        'x86-64': '7ab9c553cc127a1a3c50cf63e5b37d5acfdbf383aa1663142dc79630208f7ad2',
        'x86-64-compat32': '2810f8c74e9214688ce4b48636c98f644223399d5ee5a1adae98cb22d986b7dd',
        'x86-32': '2810f8c74e9214688ce4b48636c98f644223399d5ee5a1adae98cb22d986b7dd',
        'x86-32-smm': '88d65522a75d5d4ea9f3fd7cb6527bcbcda6f66ec8e3ffdd69cfbabd29cd9521',
        'x86-16-protected': '88d65522a75d5d4ea9f3fd7cb6527bcbcda6f66ec8e3ffdd69cfbabd29cd9521',
        'x86-16-real': '88d65522a75d5d4ea9f3fd7cb6527bcbcda6f66ec8e3ffdd69cfbabd29cd9521',
    }[arch]
    yield 'examples', digest, (bytes.fromhex(s).ljust(16, b'\0') for s in examples)
    yield 'opcodes', '7927eb3206f2b5e1bb59d3e6713399db0fd97909708c3a51b807fee5a82a0d47', generated(
        1234, ['', '48', '66', '67', 'f3', 'f2', '0f', '480f', '660f', 'f20f', 'f30f',
               '660f38', '660f3a', 'c5f8', 'c4e27d', '62f17c48', '62f27d48', '62f37d48'],
        [0xc1, 0x44], 12000, [])
    yield 'addressing', 'd4dd624c33dd6fb9e5d1e02cb60b79101a22a95a208d73feae12d187878b593c', generated(
        237, ['', '48', '66', '67', '64', 'f3', '0f', '480f', '660f', '660f38', '660f3a',
              'c5fd', 'c4e27d', '62f17c48', '62f27d48', '62f37d48'],
        [0x05, 0x04, 0x85, 0x24, 0xff, 0xe0, 0xb4, 0], 28000,
        ['', '62', 'c4', 'c5', '48', '0f', '660f'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--headless', default=os.environ.get('GHIDRA_HEADLESS', '/opt/ghidra/support/analyzeHeadless'))
    parser.add_argument('--arch', choices=LANGUAGES)
    args = parser.parse_args()
    for arch in [args.arch] if args.arch else LANGUAGES:
        compare(Path(args.headless).resolve(), arch)


def compare(headless, arch):
    processor, path, fixture, digest = LANGUAGES[arch]
    sla = (headless.parent.parent / 'Ghidra/Processors' / path).read_bytes()
    table = {
        'thumb': 'arm32',
        'arm-v8-be': 'arm8_be',
        'arm-v8t-be': 'arm8_be',
        'arm-v8-lebe': 'arm32',
        'arm-v8m-le': 'arm8m_le',
        'arm-v8m-be': 'arm8m_be',
        'arm-v7-le': 'arm7_le',
        'arm-v7-be': 'arm7_be',
        'arm-v7-lebe': 'arm7_le',
        'arm-cortex-le': 'arm7_le',
        'arm-cortex-be': 'arm7_be',
        'arm-v6-le': 'arm6_le',
        'arm-v6-be': 'arm6_be',
        'arm-v5t-le': 'arm5t_le',
        'arm-v5t-be': 'arm5t_be',
        'arm-v5-le': 'arm5_le',
        'arm-v5-be': 'arm5_be',
        'arm-v4t-le': 'arm4t_le',
        'arm-v4t-be': 'arm4t_be',
        'arm-v4-le': 'arm4_le',
        'arm-v4-be': 'arm4_be',
        'x86-64-compat32': 'x86-64',
        'x86-32': 'x86',
        'x86-32-smm': 'x86',
        'x86-16-protected': 'x86',
        'x86-16-real': 'x86',
        'aarch64-be': 'aarch64_be',
        'aarch64-le-ilp32': 'aarch64',
        'aarch64-be-ilp32': 'aarch64_be',
        'aarch64-apple': 'aarch64_apple',
        'riscv32-andestar-v5': 'andestar_v5',
        'riscv32-i': 'riscv32',
        'riscv32-ic': 'riscv32',
        'riscv32-imc': 'riscv32',
        'riscv32-g': 'riscv32',
        'riscv32-gc': 'riscv32',
        'riscv64-i': 'riscv64',
        'riscv64-ic': 'riscv64',
        'riscv64-g': 'riscv64',
        'riscv64-gc': 'riscv64',
        'mips32-be': 'mips32be',
        'mips32-le': 'mips32le',
        'mips32-be-16e': 'mips32be',
        'mips32-le-16e': 'mips32le',
        'mips32-be-r6': 'mips32r6be',
        'mips32-le-r6': 'mips32r6le',
        'mips32-be-micro': 'mips32be',
        'mips32-le-micro': 'mips32le',
        'mips64-be': 'mips64be',
        'mips64-le': 'mips64le',
        'mips64-be-16e': 'mips64be',
        'mips64-le-16e': 'mips64le',
        'mips64-be-micro': 'mips64be',
        'mips64-le-micro': 'mips64le',
        'mips64-be-r6': 'mips64be',
        'mips64-le-r6': 'mips64le',
        'mips64-be-32addr': 'mips64be',
        'mips64-le-32addr': 'mips64le',
        'mips64-be-micro-32addr': 'mips64be',
        'mips64-le-micro-32addr': 'mips64le',
        'mips64-be-r6-32addr': 'mips64be',
        'mips64-le-r6-32addr': 'mips64le',
        'powerpc32-le': 'powerpc32_le',
        'powerpc32-be-4xx': 'powerpc32_4xx_be',
        'powerpc32-le-4xx': 'powerpc32_4xx_le',
        'powerpc32-be-mpc8270': 'powerpc32_quicciii_be',
        'powerpc32-be-quicc': 'powerpc32_quicciii_be',
        'powerpc32-le-quicc': 'powerpc32_quicciii_le',
        'powerpc32-be-e500': 'powerpc32_e500_be',
        'powerpc32-le-e500': 'powerpc32_e500_le',
        'powerpc32-be-e500mc': 'powerpc32_e500mc_be',
        'powerpc32-le-e500mc': 'powerpc32_e500mc_le',
        'powerpc64-le': 'powerpc64_le',
        'powerpc64-be-32addr': 'powerpc64',
        'powerpc64-le-32addr': 'powerpc64_le',
        'powerpc64-be-a2-32addr': 'powerpc64_isa_be',
        'powerpc64-le-a2-32addr': 'powerpc64_isa_le',
        'powerpc64-be-a2alt': 'powerpc64_isa_altivec_be',
        'powerpc64-le-a2alt': 'powerpc64_isa_altivec_le',
        'powerpc64-be-a2alt-32addr': 'powerpc64_isa_altivec_be',
        'powerpc64-le-a2alt-32addr': 'powerpc64_isa_altivec_le',
        'powerpc64-be-vle-32addr': 'powerpc64_isa_vle_be',
        'powerpc64-be-vlealt-32addr': 'powerpc64_isa_altivec_vle_be',
        'ti-msp430': 'ti_msp430',
        'ti-msp430x': 'ti_msp430x',
        'avr32': 'avr32a',
        'avr8-extended': 'avr8eind',
        'avr8-atmega256': 'avr8eind',
        'avr8-xmega': 'avr8xmega',
        'pic24h': 'pic24f',
        '68000': 'm68040',
        '68030': 'm68030',
        '68020': 'm68020',
        'data-le': 'data_le',
        'data-be': 'data_be',
        'dalvik': 'dalvik_base',
        'dalvik-dex-base': 'dalvik_base',
        'dalvik-dex-kitkat': 'dalvik_dex_kitkat',
        'dalvik-odex-kitkat': 'dalvik_odex_kitkat',
        'dalvik-dex-lollipop': 'dalvik_dex_kitkat',
        'dalvik-marshmallow': 'dalvik_dex_marshmallow',
        'dalvik-dex-nougat': 'dalvik_dex_nougat',
        'dalvik-dex-oreo': 'dalvik_dex_oreo',
        'dalvik-dex-pie': 'dalvik_dex_pie',
        'dalvik-dex-android10': 'dalvik_dex_pie',
        'dalvik-dex-android11': 'dalvik_dex_pie',
        'dalvik-dex-android12': 'dalvik_dex_android12',
        'dalvik-dex-android13': 'dalvik_dex_android12',
        'hc05-m68hc05tb': 'hc05',
        'hc08-mc68hc908qy4': 'hc08',
        'hcs08-mc9s08gb60': 'hcs08',
        'hcs12-legacy': 'hcs12x',
        'loongarch32-ilp32f': 'loongarch32_f32',
        'loongarch32-ilp32d': 'loongarch32_f64',
        'loongarch64-lp64f': 'loongarch64_f32',
        'loongarch64-lp64d': 'loongarch64_f64',
        'm16c60': 'm16c_60',
        'm16c80': 'm16c_80',
        '6805': 'm6805',
        '6809': 'm6809',
        'nds32-be': 'nds32be',
        'nds32-le': 'nds32le',
        'pa-risc': 'pa_risc32be',
        'sparc32': 'sparcv9_32',
        'sparc64': 'sparcv9_64',
        'sh-1': 'sh1',
        'sh-2': 'sh2',
        'sh-2a': 'sh2a',
        'superh4-be': 'superh4_be',
        'superh4-le': 'superh4_le',
        'ebpf-be': 'ebpf_be',
        'ebpf-le': 'ebpf_le',
        'v850e3v5': 'v850e3',
        'xtensa-be': 'xtensa_be',
        'xtensa-le': 'xtensa_le',
        'z8401x': 'z80',
        'z182': 'z180',
        'tricore-tc172x': 'tricore',
        'tricore-tc176x': 'tricore',
        'tricore-tc29x': 'tricore',
        'toy-be-32': 'toy_be',
        'toy-be-32-posstack': 'toy_be_pos_stack',
        'toy-le-32': 'toy_le',
        'toy-be-32-wordsize2': 'toy_wsz_be',
        'toy-le-32-wordsize2': 'toy_wsz_le',
        'toy-be-64': 'toy64_be',
        'toy-be-64-harvard': 'toy64_be_harvard',
        'toy-be-64-harvard-rev': 'toy64_be_harvard_rev',
        'toy-le-64': 'toy64_le',
        'toy-be-32-builder': 'toy_builder_be',
        'toy-le-32-builder': 'toy_builder_le',
        'toy-be-32-builder-align2': 'toy_builder_be_align2',
        'toy-le-32-builder-align2': 'toy_builder_le_align2',
    }.get(arch, arch)
    language = ROOT / f'src/analysis/{table}.packed'
    notice = b"Ferrodora removed the SLA v4 header and decompressed Ghidra's SLEIGH payload. See NOTICE.\n"
    if hashlib.sha256(sla).hexdigest() != digest or notice + zlib.decompress(sla[4:]) != language.read_bytes():
        raise ValueError(f'expected the pinned Ghidra 12.3 DEV {arch} language')
    if arch == 'hexagon':
        spec_path = headless.parent.parent / 'Ghidra/Processors/Hexagon/data/languages/hexagon.pspec'
        spec = spec_path.read_bytes()
        if hashlib.sha256(spec).hexdigest() != '75cd1dcf92b9bc66c5ad19df93b432b98b735ef2efec2da0ae46dd83c2e92553':
            raise ValueError('expected the pinned Ghidra 12.3 DEV Hexagon processor spec hexagon.pspec')
        aliases = sorted((r.attrib['name'], r.attrib['rename'])
                         for r in ET.fromstring(spec).iter('register') if 'rename' in r.attrib)
        embedded = ROOT / 'src/analysis/hexagon.aliases'
        alias_notice = "# Ferrodora extracted and sorted register renames from Ghidra's hexagon.pspec. See NOTICE.\n"
        if embedded.read_text() != alias_notice + ''.join(f'{name}={alias}\n' for name, alias in aliases):
            raise ValueError('embedded Hexagon register aliases hexagon.aliases differ from Ghidra')
    if arch.startswith('powerpc'):
        if arch == 'powerpc32-be-mpc8270':
            spec_name = 'ppc_32_mpc8270.pspec'
            spec_digest = '1d2e41c8476219ca1c6d6981b18dad056c1d91e967d24124e063a90bca434a53'
            alias_name = 'powerpc32_mpc8270.aliases'
        elif arch.startswith('powerpc32'):
            spec_name = 'ppc_32.pspec'
            spec_digest = '53d7f488dcb6788b9ccc4090b51547c0fc3cd45c33e6c16e7703254e67ce69cd'
            alias_name = 'powerpc32.aliases'
        else:
            spec_name = 'ppc_64.pspec'
            spec_digest = '3b29e2aa98abf1de15417575ab985b6f737dcde66a0b0d21962a908bb51669fa'
            alias_name = 'powerpc64.aliases'
        spec_path = headless.parent.parent / 'Ghidra/Processors/PowerPC/data/languages' / spec_name
        spec = spec_path.read_bytes()
        if hashlib.sha256(spec).hexdigest() != spec_digest:
            raise ValueError(f'expected the pinned Ghidra 12.3 DEV PowerPC processor spec {spec_name}')
        aliases = sorted((r.attrib['name'], r.attrib['rename'])
                         for r in ET.fromstring(spec).iter('register') if 'rename' in r.attrib)
        embedded = ROOT / f'src/analysis/{alias_name}'
        alias_notice = f"# Ferrodora extracted and sorted register renames from Ghidra's {spec_name}. See NOTICE.\n"
        if embedded.read_text() != alias_notice + ''.join(f'{name}={alias}\n' for name, alias in aliases):
            raise ValueError(f'embedded PowerPC register aliases {alias_name} differ from Ghidra')
    with tempfile.TemporaryDirectory(prefix='ferrodora-lift-') as tmp:
        root = Path(tmp)
        env = dict(os.environ, XDG_CONFIG_HOME=str(root / 'config'), XDG_CACHE_HOME=str(root / 'cache'))
        for name, digest, slots in batches(arch, root):
            data = b''.join(slots)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f'fixture hash mismatch for {name}')
            folder = root / name
            folder.mkdir()
            image = folder / 'lift.bin'
            image.write_bytes(data)
            facts = folder / 'lift.facts'
            loader_base = {
                'x86-16-real': '1000:0000',
                'ti-msp430': '0x1000',
                '6502': '0x1000',
                '65c02': '0x1000',
                '8051': '0x1000',
                'cip51': '0x1000',
                '8085': '0x1000',
                'hc12': '0x1000',
                'm8c': '0x1000',
                '6805': '0x1000',
                '6809': '0x1000',
                'h6309': '0x1000',
                'mcs96': '0x1000',
                'z80': '0x1000',
                'z8401x': '0x1000',
                'z180': '0x1000',
                'z182': '0x1000',
                'avr8': '0x1000',
                'avr8-extended': '0x1000',
                'avr8-atmega256': '0x1000',
                'avr8-xmega': '0x1000',
                'pic12c5xx': '0x0200',
                'pic16': '0x0200',
                'pic16c5x': '0x0200',
                'pic16f': '0x0200',
                '8048': '0x0400',
                'pic17c7xx': '0x1000',
                'cp1600': '0x1000',
                'hc05': '0x2000',
                'hc05-m68hc05tb': '0x2000',
                'hc08': '0x2000',
                'hc08-mc68hc908qy4': '0x2000',
                'hcs08': '0x2000',
                'hcs08-mc9s08gb60': '0x2000',
                'pic24e': '0x200800',
                'pic24f': '0x200800',
                'pic24h': '0x200800',
                'dspic30f': '0x200800',
                'dspic33f': '0x200800',
                'dspic33e': '0x200800',
                'dspic33c': '0x200800',
                'toy-be-32-wordsize2': '0x200800',
                'toy-le-32-wordsize2': '0x200800',
            }.get(arch, '0x401000')
            script_base = {
                'x86-16-real': '0x10000',
                'ti-msp430': '0x1000',
                '6502': '0x1000',
                '65c02': '0x1000',
                '8051': '0x1000',
                'cip51': '0x1000',
                '8085': '0x1000',
                'hc12': '0x1000',
                'm8c': '0x1000',
                '6805': '0x1000',
                '6809': '0x1000',
                'h6309': '0x1000',
                'mcs96': '0x1000',
                'z80': '0x1000',
                'z8401x': '0x1000',
                'z180': '0x1000',
                'z182': '0x1000',
                'avr8': '0x2000',
                'avr8-extended': '0x2000',
                'avr8-atmega256': '0x2000',
                'avr8-xmega': '0x2000',
                'pic12c5xx': '0x0400',
                'pic16': '0x0400',
                'pic16c5x': '0x0400',
                'pic16f': '0x0400',
                '8048': '0x0400',
                'pic17c7xx': '0x2000',
                'cp1600': '0x2000',
                'hc05': '0x2000',
                'hc05-m68hc05tb': '0x2000',
                'hc08': '0x2000',
                'hc08-mc68hc908qy4': '0x2000',
                'hcs08': '0x2000',
                'hcs08-mc9s08gb60': '0x2000',
            }.get(arch, '0x401000')
            command = [headless, folder, 'project', '-import', image, '-noanalysis', '-scriptPath', HERE,
                       '-postScript', 'LiftFacts.java', facts, script_base, '-deleteProject',
                       '-loader', 'BinaryLoader', '-processor', processor, '-loader-baseAddr', loader_base]
            result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode or not facts.exists() or not facts.read_text().endswith('END\n'):
                raise RuntimeError(result.stdout)
            if name == 'examples' and facts.read_text() != (HERE / f'fixtures/{fixture}.facts').read_text():
                raise ValueError('checked-in facts differ from Ghidra')
            subprocess.run(['cargo', 'test', '--offline', '--test', 'lifting', '--', '--ignored',
                            '--exact', 'live_ghidra_comparison'], cwd=ROOT, check=True,
                           env=dict(os.environ, FERRODORA_ARCH=arch, FERRODORA_LIFT_DIR=str(folder)))
            print(f'{arch} {name} matched {len(data) // 16} slots', flush=True)


if __name__ == '__main__':
    main()
