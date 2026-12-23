# diytun — Mieru 风格双端加密 TCP TUN 原型（ARM64 NEON + NPU Core 6 辅助源码）

本目录是面向 **HG5585F-CT (`AN7581` / Cortex-A53)** 的自包含原型，用于验证：
1. 在双端 Linux TUN (`IFF_TUN | IFF_NO_PI`) 上运行 **mieru 风格加密 TCP 隧道**（2 分钟 PBKDF2-SHA256 轮换密钥、24B nonce + 4B 用户 hint、加密元数据头 + 独立 payload AEAD + `AAD = meta_ct` 绑定、可选前后随机 padding、`±240s` 时间戳容差）。
2. 在 ARM64 Cortex-A53 上使用 **NEON 4-block ChaCha20** + `__uint128_t` Poly1305 加速 `XChaCha20-Poly1305`。
3. 给出对应的 **NPU Core 6 通用外层头/分流辅助固件源码**（`npu/`），演示密码学/有状态流留在 CPU、确定性外层封装/解封装与 `TX31` 转发下沉到 NPU 的职责边界。

> **安全说明**：`npu/diytun_npu_core6.c` 当前仅做 RV32IMC 编译与栈/段约束校验，**不会自动加载**到实机 `ponwrt` Core 6（实机测试仅运行用户态 `diytun`）。

## 职责拆分

| 层级 | 负责内容 | 原因 |
| --- | --- | --- |
| **ARM64 Cortex-A53 (NEON)** | `XChaCha20-Poly1305` AEAD、PBKDF2 轮换密钥、user-hint 校验、随机 padding、时间戳/防重放、TCP 流分片重组 | 依赖 NEON SIMD、动态内存与有状态协议逻辑 |
| **NPU Core 6 (`npu/`, 原型源码)** | 规则匹配（L3/L4）、固定外层头 `PREPEND/STRIP` + 补丁（`IP4_TOTLEN` / `IP4_CSUM` / 常量）、`DEC_TTL`、`L2_REWRITE`、`TX31` 直转与 `CDM1` 回退 | 无密钥、确定性、零 `.rodata/.data/.bss`、严格 `is_valid_buf_base()` DMA 边界校验 |

## 目录结构

- `src/mieru_crypto.{h,c}`：SHA-256、HMAC-SHA256、PBKDF2-SHA256、mieru 2 分钟动态密钥派生、user-hint、XChaCha20-Poly1305（支持 ARM64 NEON 4-block ChaCha20 与 `-DMIERU_FORCE_SCALAR` 标量对照）
- `src/mieru_proto.h`：72B 线格式帧头与编解码定义
- `src/diytun.c`：双端 TUN 守护进程（`--mode server|client`，32 包聚合发送批处理，2 MiB TCP 缓冲，`TCP_NODELAY`）
- `src/selftest.c`：NIST SHA-256、密钥轮换窗口、`draft-irtf-cfrg-xchacha` AEAD 向量、篡改拒绝与 1400B 吞吐基准
- `npu/diytun_npu_abi.h`：通用匹配/模板/补丁/统计共享内存 ABI（不含用户态物理地址）
- `npu/diytun_npu_core6.c`：RV32IMC Core 6 通用头处理/分流原型（零 `.rodata/.data/.bss`）
- `npu/diytun_npu.ld` / `npu/build_diytun_npu.sh`：链接脚本与构建校验脚本（限制最大单帧栈 ≤ 8 KiB）

## 构建

```bash
# 宿主构建与自测
make -C custom/hg5585f-ct/diytun all build/selftest-scalar test
./custom/hg5585f-ct/diytun/build/selftest-scalar

# NPU Core 6 RV32IMC 原型构建校验
./custom/hg5585f-ct/diytun/npu/build_diytun_npu.sh /data/tmp/diytun-npu-build

# aarch64 Cortex-A53 NEON 交叉编译（在 CCS builder 使用 OpenWrt musl 工具链）
CC=aarch64-openwrt-linux-gcc \
CFLAGS="-std=c11 -O3 -march=armv8-a+simd -Wall -Wextra -Werror" \
LDFLAGS="-static" \
make -C custom/hg5585f-ct/diytun all build/selftest-scalar
```

## 运行示例

```bash
# 服务端 (ponwrt: 192.168.99.1)
./diytun --mode server --tun diytun0 --bind 192.168.99.1 --port 18443 \
  --user demo --pass "$DIYTUN_PASS" --mtu 1400 --max-pad 0
ip addr add 10.251.0.1/24 dev diytun0 && ip link set diytun0 up

# 客户端 (ponclient: 192.168.99.181)
./diytun --mode client --tun diytun0 --bind 192.168.99.181 --peer 192.168.99.1 --port 18443 \
  --user demo --pass "$DIYTUN_PASS" --mtu 1400 --max-pad 0
ip addr add 10.251.0.2/24 dev diytun0 && ip link set diytun0 up
```
