# Go K3s 对等验收

对照 [k3s-io/k3s v1.37.3+k3s1](https://github.com/k3s-io/k3s/tree/77c474604bef328a4fd421fd5161c9ab3acedf32/tests)，与此前二进制对照版本一致。K 版的发布号单独维护。上游升级时重新发现并逐条审查变更。

| 上游目录 | Ginkgo 套件 | 注册用例 | 每端验收 |
|---|---:|---:|---|
| tests/e2e | 16 | 177 | 177/177 |
| tests/docker | 21 | 255 | 255/255 |
| 两目录合计 | 37 | 432 | 432/432 |

[逐项清单](../tests/go_specs.jsonl)包含套件、Go 文件、行号、完整上下文和用例名称。按实际 Ginkgo 注册展开表格。例如 8 种快照配置各有 10 项，共 80 项。两种 Linux 架构须分别通过。这里统计的是上游默认注册项，未展开 CI 的所有拓扑、外部 distros-test-framework、安装与性能测试、Hydrophone 的 Kubernetes 子用例。若声明 Kubernetes 一致性，另需核验 Hydrophone 原始报告及跳过项。

## 重建清单

在 Linux 主机上使用独立的干净 Go 工作树。命令中的 dry-run 仅发现用例，JSON 中即使出现 passed 也不能计为实测。

```sh
set -eu
ref="$PWD/build/go-ref"
git clone --depth 1 --branch v1.37.3+k3s1 https://github.com/k3s-io/k3s.git "$ref"
(cd "$ref" && go test -count=1 ./tests/e2e/... ./tests/docker/... -args -ginkgo.dry-run -ginkgo.json-report=inventory.json)
python3 -B tests/go_parity.py --discover "$ref" > build/go_specs.jsonl
diff -u tests/go_specs.jsonl build/go_specs.jsonl
python3 -B tests/go_parity.py --summary
```

## 直接执行上游断言

用另一份同版本、无未跟踪文件的检出构建。只编译测试端，K 服务端继续使用 krun。需要与本项目实机测试相同的 krun、knix、kubectl、客体及包含上游清单镜像的 K3S_TEST_IMAGE_STORE。PREVIOUS 指向同架构旧版 K 二进制。每次使用新的输出目录。

```sh
set -eu
git -C build/go-ref worktree add --detach ../go-assert-ref HEAD
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) exit 2 ;;
esac
python3 -B tests/build_go_assertions.py build/go-assert-ref "build/go-$arch" "$arch"
python3 -Bu tests/run_cri_e2e.py python3 -Bu tests/run_go_assertions.py \
  "build/go-$arch" "$PREVIOUS" "build/go-results-$arch"
```

诊断从上游直接编译 10 个 It，保留 Go 客户端、清单、断言和超时。每次运行都检查两个逻辑节点 Ready，结束时删除工作负载并检查 CRI 清零。

| 来源 | 断言数 | K 环境实测内容 |
|---|---:|---|
| docker/basics | 2 | 创建本地卷、确认 Pod 就绪 |
| docker/skew | 1 | 当前服务端和上个版本的 agent 共同运行卷工作负载 |
| e2e/validatecluster | 1 | 使用上游 e2e 客户端部署 DaemonSet 并核对就绪数 |
| docker/upgrade | 6 | 回退再升级前后分别检查卷 Pod、DaemonSet 和 nslookup |

上游 DeployWorkload 找不到文件时可能返回成功。构建器复制所选断言实际引用的清单，缺失即失败。例如该版本 docker/hardened 引用了 hardened-netpool.yaml，资源目录中只有 hardened-netpol.yaml。原样运行时还需核对策略实际落地。

旧版 K 对有名容器返回 main，因此先用新 K 创建 Pod，回退旧 K 验证可读，再升级检查原 UID。直接创建的 Pod 保存容器名，历史行默认 main，控制器模板仍有固定名称的路径。跨补丁版本与上游跨次版本不同，两个逻辑节点也不能替代原始 Docker、Vagrant 拓扑。这 10 个断言全部单列，不计入完整套件。

Linux IPv4 Pod 的 DNS 回归同时使用 getent 和上游 nslookup。knix 在地址族不可用时返回 EAFNOSUPPORT，未显式指定 MALLOC_ARENA_MAX 时为 Pod 设置 1，避免旧版 glibc 建立第二个大分配区。Pod UDP 的 sendmsg 复用 sendto 的地址映射和端口分配，支持多个数据段，拒绝超长数据报和辅助控制消息。此变更不提供双栈支持。

Linux x86_64 动态 ELF Pod 在未指定内存限制时使用 128 MiB 虚拟地址分配区，以容纳旧版动态加载器的共享库对齐空隙。显式限制优先，静态程序和 ARM64 保留原有默认值。旧 glibc 的 time 和 gettimeofday 均通过客体时钟接口读取时间。

## 完整报告检查

`make verify-go-parity GO_EVIDENCE=/path/to/reports RUN_ID=...` 从干净 K 提交执行。清单摘要固定，更新必须对照重新发现的完整清单。有效批次中的缺失项按架构及套件汇总，任一缺口都会使验收失败。目录根放两份 tests/linux_coverage.py 生成的覆盖率报告。x86_64 和 aarch64 子目录各包含以下文件。

- k3s 为实际被测 ELF，campaign.json 必须精确包含 upstream、commit、run、arch、runtime、sha256，依次为固定的上游提交、K 提交、批次、架构、krun 和二进制摘要。
- 每个套件目录如 x86_64/e2e/validatecluster/ 存放真实 Ginkgo JSON 报告，每个文件一套。检查器逐项匹配注册位置、上下文与状态。仅 docker/conformance 的串并行互斥项允许分别运行，各项均需实际通过。
- 报告和二进制必须来自可信运行器。检查器无法单靠 JSON 验证远端实际部署的程序、底层网络拓扑和子进程行为。须另审部署记录和子测试报告。缺少真实部署证据时禁止宣布全量通过。

当前缺少将上游 Vagrant 和 Docker 环境完整接到 K 版的执行器。优先核对多服务器 etcd 仲裁与恢复、S3 和压缩快照、双栈与网络策略执行、外部镜像仓库、跨版本升级和一致性测试。Wasm 用例明确检查 containerd shim，Nix snapshotter 也有特定运行时依赖。按 krun-only 约束保留这些缺口，不引入其他运行时，不以删除、跳过或替换断言达成 100%。
