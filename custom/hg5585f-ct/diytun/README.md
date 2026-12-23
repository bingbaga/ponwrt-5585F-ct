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

## 实测基准（`ponwrt` AN7581 A53 ↔ `ponclient` x86_64，2026-12-23）

### 1. Cortex-A53 单核 `1400B` XChaCha20-Poly1305 自测
- `aarch64-neon-4blk`：**`90.3 MB/s (757.3 Mbps)`**
- `portable-c`（标量）：**`67.8 MB/s (568.7 Mbps)`**
- NEON 相对标量提升：**`+33.2%`**

### 2. 双端 `diytun0` (`10.251.0.1/24` ↔ `10.251.0.2/24`, MTU `1400`) `iperf3`

| 场景 | 吞吐 (Mbps) | 重传 / 丢包 / 抖动 | `ponwrt` 总 CPU（单核峰值） |
| --- | ---: | --- | --- |
| 基线无隧道 TCP TX (`-P 1`) | 928.4 | retr=174 | 33.6% (`cpu0:87%`, sirq 12.4%) |
| 基线无隧道 TCP RX (`-P 1 -R`) | 938.5 | retr=0 | 15.7% (`cpu0:27%`, sirq 6.6%) |
| `max_pad=0` TCP TX (`-P 1`, 解密) | **196.6** | retr=0 | 37.7% (`cpu2:93%`, usr 12.3% sys 21.0% sirq 4.4%) |
| `max_pad=0` TCP TX (`-P 4`, 解密) | 195.2 | retr=174 | 38.8% (`cpu2:95%`, usr 11.9% sys 22.2% sirq 4.7%) |
| `max_pad=0` TCP RX (`-P 1 -R`, 加密) | **258.2** | retr=0 | 30.6% (`cpu2:94%`, usr 14.8% sys 12.9% sirq 2.9%) |
| `max_pad=0` TCP RX (`-P 4 -R`, 加密) | 227.8 | retr=22 | 29.5% (`cpu2:94%`, usr 13.4% sys 12.8% sirq 3.3%) |
| `max_pad=0` UDP TX `100M` (`-l 1350`) | 100.0 | 0.00% / 0.029 ms | 36.1% (`cpu3:62%`, sirq 11.3%) |
| `max_pad=0` UDP RX `100M -R` (`-l 1350`) | 100.0 | 0.01% / 0.062 ms | 32.7% (`cpu3:66%`, sirq 5.7%) |
| `max_pad=0` UDP TX `300M` (`-l 1350`) | 300.0 | 6.78% / 0.032 ms | 39.7% (`cpu3:94%`, sirq 5.8%) |
| `max_pad=0` UDP RX `300M -R` (`-l 1350`) | 300.0 | 0.96% / 0.035 ms | 37.7% (`cpu2:87%`, sirq 3.2%) |
| `max_pad=64` TCP TX (`-P 1`, 解密) | **194.2** | retr=0 | 36.9% (`cpu2:93%`, usr 11.3% sys 20.8% sirq 4.8%) |
| `max_pad=64` TCP RX (`-P 1 -R`, 加密) | **255.0** | retr=0 | 30.2% (`cpu2:94%`, usr 14.5% sys 12.7% sirq 3.0%) |
| `max_pad=64` UDP TX `100M` (`-l 1350`) | 100.0 | 0.00% / 0.023 ms | 36.5% (`cpu2:63%`, sirq 10.9%) |
| `max_pad=64` UDP RX `100M -R` (`-l 1350`) | 100.0 | 0.00% / 0.077 ms | 32.7% (`cpu3:54%`, sirq 5.6%) |

- `max_pad=0` 双向 RTT `1.190 ms` avg（`0%` 丢包），`ponclient` 统计 `tx=657,173` / `rx=699,583` 包（1.53 GB），`auth_fail=0` / `replay_drop=0` / `bad_frame=0`。
- `max_pad=64` 双向 RTT `1.280 ms` avg（`0%` 丢包），两端字节级完全对称（`ponwrt tx=303,798 / rx=271,757`，`ponclient tx=271,757 / rx=303,798`），`auth_fail=0` / `replay_drop=0` / `bad_frame=0`。
- 当前瓶颈是**单线程用户态事件循环打满 1 个 A53 核心**（`cpu2: 93–95%`）以及逐包 `read/write /dev/net/tun` + 每包独立 32B 头 AEAD / `HChaCha20` 系统调用与内存拷贝开销，而非加密本身（纯 1400B NEON AEAD 可达 `757 Mbps`/核）。后续提速方向：多 TCP 连接分核、合并头+负载减少一次 `HChaCha20`、NEON 向量化 Poly1305、`recvmmsg`/`sendmmsg` 或 `vhost-net`/NPU `FE IFC` 分流。

