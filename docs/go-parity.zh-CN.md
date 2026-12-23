# Go K3s 对等验收

> **状态说明（`v1.37.10`）**：K3s `v1.37.10` 已在 Linux ARM64 真实双节点集群上通过 **462 / 462（100.0%）** 官方 Kubernetes v1.37.3 CNCF Conformance（见 [conformance-v1.37.10-linux-arm64.json](../benchmarks/conformance-v1.37.10-linux-arm64.json)）。本文档记录上游 `k3s-io/k3s` 仓库特有的 Ginkgo 发行版集成套件（`tests/e2e`、`tests/docker`）对等发现与验证框架。

对照 [k3s-io/k3s v1.37.3+k3s1](https://github.com/k3s-io/k3s/tree/77c474604bef328a4fd421fd5161c9ab3acedf32/tests)，与此前二进制对照版本一致。K 版的发布号单独维护。上游升级时重新发现并逐条审查变更。

| 上游目录 | Ginkgo 套件 | 注册用例 | 每端验收目标 |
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

诊断从上游直接编译 11 个 It，保留 Go 客户端、清单、断言和超时。每次运行都检查两个逻辑节点 Ready，结束时删除工作负载并检查 CRI 清零。

| 来源 | 断言数 | K 环境实测内容 |
|---|---:|---|
| docker/basics | 2 | 创建本地卷、确认 Pod 就绪 |
| docker/skew | 1 | 当前服务端和上个版本的 agent 共同运行卷工作负载 |
| e2e/validatecluster | 2 | 核对 DaemonSet 就绪数并在 Pod 内解析 kubernetes.default |
| docker/upgrade | 6 | 回退再升级前后分别检查卷 Pod、DaemonSet 和 nslookup |

上游 DeployWorkload 找不到文件时可能返回成功。构建器复制所选断言实际引用的清单，缺失即失败。例如该版本 docker/hardened 引用了 hardened-netpool.yaml，资源目录中只有 hardened-netpol.yaml。原样运行时还需核对策略实际落地。

旧版 K 对有名容器返回 main，因此先用新 K 创建 Pod，回退旧 K 验证可读，再升级检查原 UID。直接创建的 Pod 保存容器名，历史行默认 main，控制器模板仍有固定名称的路径。跨补丁版本与上游跨次版本不同，两个逻辑节点也不能替代原始 Docker、Vagrant 拓扑。这 [11 个断言](../benchmarks/66c8984-orbstack/go-assertions/)全部单列，不计入完整套件。

Linux IPv4 Pod 的 DNS 回归同时使用 getent 和上游 nslookup。knix 在地址族不可用时返回 EAFNOSUPPORT，未显式指定 MALLOC_ARENA_MAX 时为 Pod 设置 1，避免旧版 glibc 建立第二个大分配区。Pod UDP 的 sendmsg 复用 sendto 的地址映射和端口分配，支持多个数据段，拒绝超长数据报和辅助控制消息。此变更不提供双栈支持。

Linux x86_64 动态 ELF Pod 在未指定内存限制时使用 128 MiB 虚拟地址分配区，以容纳旧版动态加载器的共享库对齐空隙。显式限制优先，静态程序和 ARM64 保留原有默认值。旧 glibc 的 time 和 gettimeofday 均通过客体时钟接口读取时间。

## 完整运行 docker/network

在 Linux x86_64 和 ARM64 上，每端均通过本套件 5/5 项。旧版 de3132b 在移除默认路由后直接启动，两端均未通过第 2 项等待检查。修复后依次验证移除路由、等待、恢复路由、查询节点及清理。其余套件须分别提交完整报告。

使用独占的同架构 Docker 测试环境。原始上游用例会强制删除名为 k3s-network-test 的容器并以 privileged 模式运行新节点。执行器检测到同名容器会退出。Docker 只承载测试节点，节点内的 K 服务端使用 krun。需安装 bash、flock、iproute2、kubectl、SQLite 动态库、glibc 工具及 Python 3。构建和执行路径请避开空格，使用新的输出目录。

```sh
set -eu
ref="$PWD/build/go-assert-ref"
test "$(git -C "$ref" rev-parse HEAD)" = 77c474604bef328a4fd421fd5161c9ab3acedf32
test -z "$(git -C "$ref" status --porcelain)"
suite="$PWD/build/network.test"
(cd "$ref" && CGO_ENABLED=0 GOWORK=off go test -mod=readonly -c -ldflags='-s -w' -o "$suite" ./tests/docker/network)
bash tests/run_go_network.sh "$suite" build/k3s build/network-run
python3 -B tests/go_parity.py --suite-report docker/network build/network-run/report.json
```

报告检查逐条比对注册信息，要求每项首次运行通过。inputs.sha256 记录测试程序、K 服务端和 kubectl 的摘要。此单份检查不校验整批双架构证据。Linux 未指定节点 IP 和绑定地址且可用 iproute2 时，自动选址最多等待 60 秒，按默认路由接口和首选源地址选择全局 IPv4。无默认路由的独立节点可指定 --node-ip。未安装 iproute2 时仍采用原有回环默认值。

## 完整运行 docker/selinux

该套件在 7 个原版发行版镜像中测试安装脚本和仓库解析，共 21 项，另有 1 项跳过 RPM 安装的行为测试。上游测试创建占位 k3s 文件、关闭服务启动并允许 RPM 安装警告。因此 22 项只能证明脚本进入预期分支、写入预期仓库且包管理器从该仓库解析到包，不能证明实际策略生效或服务端可用。

在与 Docker 守护进程同架构的 Linux 主机运行。沿用上面的固定版本、干净工作树和 ref 变量。需要能从 SUSE、Docker Hub、发行版软件源和 rpm.rancher.io 下载镜像和软件包。临时目录须能绑定挂载到测试容器。执行器在容器内测试仓库配置，不改写宿主机策略。

```sh
set -eu
suite="$PWD/build/selinux.test"
(cd "$ref" && CGO_ENABLED=0 GOWORK=off go test -mod=readonly -c -ldflags='-s -w' -o "$suite" ./tests/docker/selinux)
bash tests/run_go_selinux.sh "$suite" build/selinux-run
bash tests/install_linux.sh build/k3s
```

完整批次的 docker/selinux 目录须同时提供 report.json 和 inputs.sha256。门禁检查安装脚本摘要与当前源码一致。真实安装测试另用临时目录、跳过宿主机 RPM 操作，比对二进制、验证拒绝覆盖并查询节点 Ready 状态和 krun 运行时。它不增加上游注册用例计数。

## 完整执行 docker/basics

在独立的 Linux 测试环境使用前述固定提交和全新输出目录。要求 Docker 守护进程与执行测试的 Linux 主机共享回环端口映射。上游会启动 privileged 容器，在失败日志中记录启动参数和 Docker 状态，请限制报告访问。OrbStack 跨虚拟机执行时需另外转发宿主机发布的 API 端口。

```sh
set -eu
suite="$PWD/build/basics.test"
(cd "$ref" && CGO_ENABLED=0 GOWORK=off go test -mod=readonly -c -ldflags='-s -w' -o "$suite" ./tests/docker/basics)
bash tests/run_go_basics.sh "$suite" build/k3s build/basics-run "$ref/tests/docker/resources/volume-test.yaml"
```

执行器保留原版 Go 测试、超时、上游节点名和地址。专用 Docker 网桥仅在宿主机回环地址发布端口。单服务器测试镜像用 K 参数指定监听地址、证书 SAN 和 kubeconfig 路径，读取上游 K3S_URL，用 K 签发的节点专用短期凭证替换测试夹具中的共享令牌。agent 只读挂载该凭证及公开 CA。该适配未改变 K 二进制的生产默认值，也未验证 Go 版共享令牌引导协议。

独立的节点检查要求两台上游节点均 Ready、运行时均为 krun 且 InternalIP 不同。该结果不计为 Ginkgo 用例。即使双节点成功入群，默认部署检查失败仍使整套测试失败。套件还要求 ctr、crictl 和离线镜像清单，当前测试镜像没有添加其他运行时或替代命令。

## 默认组件清单诊断

```sh
bash tests/probe_go_addons.sh build/k3s "$ref/manifests" build/addon-probe
```

需要离线运行时，可设置 K3S_ADDON_IMAGE_STORE 指向预载了同架构镜像的 krun images 目录。诊断创建独立的本地 K 集群，按上游默认单栈模板展开 CoreDNS、metrics-server、Traefik 和本地存储清单，并采样 6 次 Deployment 与 Pod 状态。资源不支持、缺失或 Pod 身份变化都不能判为稳定。上游系统角色使用冒号，K 的 RBAC 对象名与角色引用允许 1 至 63 个 ASCII 字母、数字及 `-_.:`，拒绝单独的 `.` 和 `..`。节点名称仍执行 DNS 标签规则。RBAC 已支持多规则、`apiGroups`、`resourceNames`、`nonResourceURLs`、`Group` 主体以及 `ClusterRole` `aggregationRule` 聚合匹配。

Service 支持在已有 IPv4 地址池内指定 `clusterIP`，可同时传入与之相同的单项 `clusterIPs`。自动分配与指定地址共用槽位，未改变地址池范围。`tests/write_transactions.py` 覆盖冲突、回滚、回收和边界。多端口 ClusterIP 支持具名 TCP/UDP 和数字目标端口，测试覆盖重启后的 Service 和 Endpoints。`make probe-coredns` 使用 `build/go-assert-ref/manifests/coredns.yaml` 及独立集群，不启用内置 DNS。macOS ARM64 已验证该 Service 保存 UDP/53、TCP/53 和 TCP/9153；原始 Deployment 已能创建。`tests/deployment_projection.py` 使用独立测试镜像验证 Deployment 的容器端口、资源字段，以及客体内只读的 Corefile 和 NodeHosts。ConfigMap、Secret 与 Projected 卷已支持运行中容器免重启热更新（`configmap_projection::refresh`）。此测试不代替真实 CoreDNS 持续就绪及 Pod 到 ClusterIP 的 DNS 和指标访问验收。

## 检查其他套件的部署前提

上游 19 个 Docker 套件调用 tests.CheckDefaultDeployments，涉及 228 项注册用例。可从上述固定版本的干净工作树运行以下只读诊断。KUBECONFIG 指向待测集群。退出码 2 表示参数或节点列表异常，1 表示默认部署检查未通过。检查结果不计入套件通过数。

```sh
probe="$PWD/tests/probe_go_deployments.go"
out="$PWD/build/probe-deployments"
(cd "$ref" && GOWORK=off go build -mod=readonly -o "$out" "$probe")
"$out" "$KUBECONFIG"
```

检查要求 kube-system 中存在 coredns、local-path-provisioner、metrics-server、traefik 四个 Deployment，且就绪副本数等于副本数。当前默认 K 节点可以 Ready，但未部署这四个对象。内置 DNS、存储和入口功能的测试不能代替真实部署检查。其余缺口为 docker/selinux 的 22 个安装脚本用例以及 tests/e2e 的 177 个用例。SELinux 套件使用占位二进制并跳过启动，应核对实际交付的安装脚本。

## 完整报告检查

`make verify-go-parity GO_EVIDENCE=/path/to/reports RUN_ID=...` 从干净 K 提交执行。清单摘要固定，更新必须对照重新发现的完整清单。有效批次中的缺失项按架构及套件汇总，任一缺口都会使验收失败。目录根放两份 tests/linux_coverage.py 生成的覆盖率报告。x86_64 和 aarch64 子目录各包含以下文件。

- k3s 为实际被测 ELF，campaign.json 必须精确包含 upstream、commit、run、arch、runtime、sha256，依次为固定的上游提交、K 提交、批次、架构、krun 和二进制摘要。
- 每个套件目录如 x86_64/e2e/validatecluster/ 存放真实 Ginkgo JSON 报告，每个文件一套。检查器逐项匹配注册位置、上下文与状态。仅 docker/conformance 的串并行互斥项允许分别运行，各项均需实际通过。
- 报告和二进制必须来自可信运行器。检查器无法单靠 JSON 验证远端实际部署的程序、底层网络拓扑和子进程行为。须另审部署记录和子测试报告。缺少真实部署证据时禁止宣布全量通过。

当前缺少将上游 Vagrant 和 Docker 环境完整接到 K 版的执行器。优先核对多服务器 etcd 仲裁与恢复、S3 和压缩快照、双栈与网络策略执行、外部镜像仓库、跨版本升级和一致性测试。Wasm 用例明确检查 containerd shim，Nix snapshotter 也有特定运行时依赖。按 krun-only 约束保留这些缺口，不引入其他运行时，不以删除、跳过或替换断言达成 100%。
