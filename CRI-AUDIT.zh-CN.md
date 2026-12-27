# k3s × krun × knix 架构审计

> [OrbStack 66c8984 验收报告](benchmarks/66c8984-orbstack/README.md)（2026-12-23）｜双节点 Linux ARM64 单轮通过 Kubernetes v1.37.3 Conformance 462/462，无重试。三轮中位数为空闲 RSS 13.44 MiB、新连接 288.0 QPS、8 并发 12,821.4 QPS 和 P99 4.80 ms。GCC 映射行覆盖率 71.88%。企业 GA 尚未通过。

## 运行边界

k3s 通过同级目录 krun/sdks/k 的 CRI v1 客户端访问 krun，Linux 和 macOS 都用 knix 执行 Linux ELF。已删除 k3s 的 Kiri 运行时、Docker 套接字发现和 krun 的 Linux 原生容器后端。旧数据库没有离线迁移工具，请保留备份并启用新目录。构建需要同级 krun、knix、kcli 源码和带 UDP 的 K v0.6.0。make test build 自动编译并嵌入目标平台的运行时。发布工作流需要与锁文件一致的 SDK，尚未验证远端 CI。详见 [README](README.zh-CN.md)。

server 和 agent 默认在各自的私有数据目录解包并校验运行时，使用 krun/cri.sock。krun 先独占状态目录和监听路径，通过私有管道确认启动，随后 k3s 验证 CRI 版本和就绪状态。网关异常退出时宿主命令失败，父进程消失时网关停止。显式传入 --container-runtime-endpoint 时，只能连接独立运行的 krun。测试覆盖重复启动、借用网关、托管 agent、双向异常退出、残留套接字、缓存损坏及符号链接。agent 借用的 CRI 套接字消失时，心跳报告未就绪和 krun://agent-offline。恢复连接后，心跳重新携带实际运行时版本，Linux 和 macOS 均有断开再恢复的测试。宿主需支持可执行数据目录。网关退出不等于所有运行中的 Pod 都已删除。

拉取镜像由 krun 网关持有。客户端断开时其他请求仍可复用拉取。网关退出时，拉取进程在 HTTP 读轮询或外部进程轮询时检查父进程，关闭连接或终止并回收下载进程。旧版测试曾在网关退出后留下工作进程和 curl。krun/tests/cri_pull_lifetime.py 使用本机延迟响应的 HTTP 仓库和 HTTPS CONNECT 代理，在 Linux 与 macOS ARM64 分别测试 SIGTERM 和 SIGKILL。两端各 4 种组合通过，核对连接关闭、进程退出、无重试和无临时文件。

| 层 | 负责 | 核验条件 |
|---|---|---|
| k3s | 期望状态、调度、租约、状态提交和删除 | 调度时检查就绪和租约，提交或清理时核对 Pod UID、节点、版本和删除状态 |
| krun | CRI、镜像、沙箱、容器、日志、退出记录 | 读取失败不能当作资源已删除，旧沙箱的路由和令牌不得指向新沙箱 |
| knix | ELF、系统调用、文件和网络授权 | 离线客体以 37 退出，独立网络探针验证真实 TCP 和 UDP 投递 |

## Service 地址和端口归属

- 地址、监听端口、资源版本与事件在同一 SQLite 写事务内提交。地址只保存唯一的整数槽位，API 与 DNS 从同一函数计算地址。槽位 0 保留给 default/kubernetes，地址为 10.43.0.1。动态地址从 10.43.0.10 到 10.43.255.254，跳过各段末尾的 .0 和 .255，共 65,015 个。分配按索引顺序扫描到第一个空位，最坏耗时仍随已分配数量线性增长。按名称读取单个 Service 走命名空间与名称的唯一索引。
- 创建必须提供 spec.ports 下的单个 TCP 端口。拒绝旧式顶层端口、静态 ClusterIP、非 TCP 和多端口。NodePort 在 30000–32767 内分配。LoadBalancer 的服务端口同样占用宿主监听端口，同一服务的两个端口相同时只监听一次。该实现不提供外部负载均衡器。
- 代理每 250 毫秒比对已排序的监听记录，所有权变化时关闭旧套接字。排队请求按接收时的 UID 查找端点，已连接的流保留原上游。去掉了 16 个端口上限，但仍受文件描述符、外部程序占用和 4 个转发工作线程限制。绑定失败会重试，API 分配成功不保证端口已经可用。
- 测试在私有库占满地址池，核验失败后版本不变、回收槽位 4096 得到 10.43.16.41、损坏地址不会从 GET 和 LIST 返回。K 集成测试独立填满 2,768 个 NodePort。代理测试同时验证 21 个端口，另占满四个转发线程，删除并重建同名同端口 Service，旧队列收到 503，既有连接和新连接分别回显成功。
- 发布数据库表和系统记录使用同一事务。server、token 和 secrets-encrypt 遇到旧版文本 cluster_ip 表会返回错误。测试逐次比较 sqlite_master 和原有 Service，确保拒绝时没有残留半套新表。旧库需备份并单独保留，当前不支持直接升级。

## 已验证的链路

- RuntimeReady 和 NetworkReady 分开报告。只有退出码的探针不能证明通信能力。网络探针成功缓存 10 秒，按单调时钟过期。探针不检查跨主机、上游 DNS、镜像仓库或所有系统调用。
- 同一个 krun 网络中的沙箱使用独立目录。Pod IPv4 地址解析到带沙箱标识的路径，旧代清理检查链接目标。通配地址开放给本网络，127.0.0.1 保持私有。TCP 和 UDP 分开租用端口。目录和文件锁以宿主用户为信任边界，不能隔离同一宿主账号的恶意进程。持久化前崩溃仍可能留下孤立目录。
- k3s 的 Ingress、Service API 代理和 NodePort 先核对端点归属及状态，再使用 krun 的 PodSandboxStatus 扩展 krun.podSocketDir。连接失败时在发送请求前轮换端点。该路径依赖同一宿主上的文件系统可见性。内置 DNS 响应宿主 UDP 和 TCP 查询。独立 UDP 线程使用单独的 SQLite 连接，避免同步 ExecSync 和客体 DNS 查询相互等待。k3s 通过 CRI DNSConfig 指定 10.43.0.2、命名空间搜索域和 ndots:5。krun 将解析配置写入容器私有快照。启动 krun cri serve 时设置 KRUN_DNS_PROXY=10.43.0.2:15353，k3s server 使用 --dns-port 15353。需为 k3s 保留宿主回环端口，不能允许无关进程接管。当前 Pod DNS 仅代理 UDP，无外部递归。解析出 ClusterIP 不代表支持透明转发。
- knix 通过独立 ELF 路径保留客体 argv[0]，支持 BusyBox 多调用入口。快照中的绝对符号链接改为客体根目录内的相对目标。CRI 传递 Pod 主机名，客体 uname 和 HOSTNAME 已验证。可写容器的根层独立，ExecSync 可见同一容器创建的文件。bin、sbin、usr、lib、lib64 默认只读，依赖写入 /usr 的镜像需另行评估。

- Pod、Deployment、DaemonSet、Job、CronJob 和 agent 共用 pod_wire.k 的容器解析。创建请求要求标准 containers 数组，当前只支持一个容器，返回的容器名固定为 main。command 和 args 必须是字符串数组。空参数、空格和引号通过 JSON 读回测试。已删除平铺 Pod、Deployment 创建字段和运行时单字符串命令路径。超长字段、重复环境变量名、未知 fieldRef 和多容器请求返回 422。CronJob 未存储环境变量，Job 和 CronJob 未存储端口，创建时拒绝这些组合。Job 测试在客体内检查显式环境变量，检查通过后才以成功状态退出。
- server 和 agent 通过标准 Pod 容器字段传递 command、args、env、containerPort 和 hostPort。变量值与 fieldRef 分开存储。需要 Pod IP 的容器先创建沙箱，核对沙箱 ID、管理标签、Pod UID 和节点后再展开变量。测试从宿主访问同一端口，先后读取两代 Alpine Pod 返回的 IP、节点名及含保留前缀的普通字符串。删除了普通 JSON 请求隐式调用 shell 的 exec 分支。
- 命名空间删除在单个事务中清理子资源，存在 Pod 时保留 Terminating 状态。最后一个 Pod 清理确认提交后才允许重用名称。回滚测试在清理 Secret 时注入 SQLite 错误，检查 Pod、命名空间、配置、版本和事件。Pod 和命名空间的 DELETE 检查 UID 与 resourceVersion 前置条件，默认 ServiceAccount 随命名空间重建获得新 UID。API 时间戳取自持久化数据，未记录的容器启动时间省略。
- NetworkPolicy 以 spec 为唯一存储来源，使用 SQLite JSON 函数提取选择器并处理 JSON Merge Patch。测试验证 POST、重复创建冲突、GET、列表、PUT、过期版本冲突、PATCH、超限拒绝和 DELETE。spec 上限为 2,047 字节，选择器上限为 511 字节。尚无策略执行链路，不能依赖这些对象隔离流量。

## 启动与密钥

- 签发 system:nodes 令牌必须指定 --node。尚无节点时，令牌只可注册指定节点，创建节点与绑定令牌在同一事务完成。注册前为同名节点签发的其他令牌无法接管节点。为已有节点签发新令牌会直接授权访问该实例，应按节点凭据管理。续租在写事务内复核凭据记录、节点名和 UID。凭据过期或撤销后，agent 在下次心跳被拒时退出。旧库缺少 node_uid，请使用新数据目录并重新签发令牌。
- 调度器和 DaemonSet 在提交时复核节点 UID，并写入 Pod。worker 查询按凭据的节点 UID 过滤，访问配置、上报状态和清理时核对节点名、节点 UID、Pod UID 和版本。管理员调用状态或清理子资源时需要额外提交 nodeUID。节点仍有 Pod 时删除返回 409，避免在清理确认前丢失责任节点。删除节点和撤销该名称的所有工作节点令牌同事务提交。新节点即使同名也获得新 UID。
- Linux 和 macOS ARM64 已验证同一主机上两个独立网关。禁止唯一节点调度后连续三次协调无容器。恢复后运行静态 ELF。加入第二个节点，禁止第一个节点调度，第二个网关单独创建、启动并回收 Pod。跨节点读取、状态写入、清理和凭据撤销均有真实 TLS 检查。本机与独立 agent 的 Pod 引用缺失的 ConfigMap 和 Secret 时，节点已确定，CRI 库存仍为空。补齐两者后，测试通过日志核对静态客体收到的环境变量。
- Linux 和 macOS 的托管测试会阻止数据库将 Pod 写为 Running。测试核对 krun 的 RunPodSandbox 与 RemovePodSandbox 事件指向同一个沙箱，确认本机和独立 agent 都能在提交失败时回收刚创建的实例。清理确认写入失败时，即使容器已清空，节点仍不能删除。解除故障后由 agent 重试完成清理。此处只验证服务端明确拒绝请求的情况。
- worker 首次发现 Scheduled Pod 时按节点名、节点 UID 和管理标签读取一次 krun 容器列表。读取失败时暂停启动。恢复要求唯一匹配，容器和沙箱状态必须确认归属，镜像引用必须一致。首次上报收到完整的 404、409 或 422 才允许回收新实例。响应丢失或截断时保留实例。再次同步若仍为 Scheduled，复用原容器 ID 补报，若已为 Running，检查已提交的容器。补报冲突时保留实例，避免误删延迟提交的容器。真实 HTTPS 代理分别丢弃提交前请求、提交后响应和截断 409 响应，逐例核对一次建沙箱、一次启动、原容器 ID、客体输出和清理后空库存。
- 测试暂停 worker，在其独立网关中为同一分配调用两次 RunPodSandbox 与 CreateContainer。恢复 worker 后，至少三轮同步没有 StartContainer 事件。测试端删除重复沙箱后，worker 对留下的原容器执行一次 StartContainer，读到预期客体输出，Pod 删除后库存归零。这个测试模拟 Created 状态遗留，没有模拟宿主断电。双实例冲突需要外部处置。
- 身份测试包括注册写入失败后的令牌回滚、同名引导令牌竞争、撤销失败时回滚节点删除、同名重建后拒绝旧凭据，以及暂停 agent 后注入旧节点 UID。最后一种情况下，即使 Pod 名称、UID 和版本都正确，令牌持有者也无法列出该 Pod、获取配置或更新状态。应用层测试还模拟鉴权后、写事务前撤销令牌，分别核验首次注册和续租被拒。
- 通过 HTTPS 请求 Pod 的 environment 子资源。服务端核对绑定令牌，在单个 SQLite 读事务内核对 Pod UID、版本、节点、Scheduled 阶段、删除标记和命名空间状态。仅使用已持久化的引用名取值。拒绝其他节点、旧版本和旧 UID，普通列表只包含引用。授权以请求准入时为准，已发给节点的值无法撤回。客体进程、节点运行时数据和应用日志仍可能包含明文。

- TLS 目录与默认 kubeconfig 均不存在时才自动初始化。如果两者一起丢失，当前实现无法区分全新目录和已丢失身份的旧目录。重启和 certificate check 会验证 CA 自签名、叶证书签名和用途，并从三把私钥重建公钥进行比对。启动失败保留现有文件。certificate rotate 只更新叶证书，rotate-ca 接受标准文件 server-ca.crt 和 server-ca.key，要求自签名 P-256、SEC1 密钥及与 k3s-ca 签发者匹配的主体。移除了旧的 root-ca.pem 路径。未覆盖完整的证书撤销或有效期校验。
- 证书文件逐个原子替换，六个文件整体没有跨文件事务。换根前应离线备份，避免并发写入。测试逐个移走六个文件、替换同类证书和密钥、篡改私钥标量并保留公钥、导入错配 CA，检查拒绝后原文件内容保持不变。
- 快照列表复用 K v0.6.0 的 list_dir 按字节排序结果，直接读取文件大小，避免逐个读入整个备份和重复排序。列表和保留策略只使用不超过 127 字节的合法普通文件名。旧版把 128 字节文件名截成同前缀的 127 字节文件名，按保留两个快照清理时误删了合法文件。回归测试还包含临时文件、目录和符号链接。
- Namespace、ConfigMap 和 Secret 的 Protobuf 创建请求统一使用 krun SDK 的 wire 解码器。先校验封装版本与资源类型，拒绝截断字段、重复的单值字段及不支持的 ConfigMap binaryData、Secret immutable=true。旧版对有效名称后跟截断数据的 ConfigMap 返回 201，新版返回 422，随后 GET 返回 404。Secret 的 data 和 stringData 按 JSON 写入路径合并，同键以 stringData 为准。
- Pod 列表、表格和 watch 共享字段解析及筛选。支持 metadata.name、metadata.namespace、spec.nodeName 和 status.phase，支持等于和不等于。未知字段或畸形条件在读取库存前返回 422，空列表也会检查。列表原地保留选中项的相对顺序。没有游标的 watch 保留快照模式，带正数游标的 watch 使用下文的有界等待。
- PVC 未指定容量时使用 1,024 MiB。显式请求支持正整数字节串以及 Ki、Mi、Gi、Ti、k、M、G、T，按实际字节向上取整到 MiB。小数、未知单位、非正值和超出有符号 64 位字节数的请求返回 422。此处只验证容量记录，不保证宿主磁盘配额。
- 快照使用只读源连接，避免恢复时将备份切到 WAL 模式。恢复目标不能与源路径相同或留有 WAL、SHM 或回滚日志。写入随机临时文件后检查权限，再以重命名发布。检查只覆盖操作前已存在的辅助文件，仍需停止目标服务，避免并发写入。测试校验原快照字节、辅助文件、同路径别名、无效数据库以及替换失败后的临时文件清理。
- 首次启动时，管理员令牌优先读取显式参数、配置或 server/token。没有配置时生成独立的随机令牌。JWT 签名密钥另存于 server/jwt-key。目录权限 0700，两个凭据文件的权限均为 0600。测试检查两个数据目录生成不同凭据、重启复用、令牌轮换不影响签名密钥，以及空令牌文件导致启动失败。
- Secret 初始密钥单独生成，也可以在新数据库首次启动时用 --enc-key 指定。已有密钥状态以数据库为准。存在 Secret 但缺少密钥状态时拒绝重新初始化。默认兼容模式仍在同库保存密钥。指定数据目录的独立服务器可选择 [外置 KEK](docs/external-secret-keys.zh-CN.md)，只在库中保留经认证封装的 DEK 和密钥 ID。旧库须离线重建。历史快照仍可能含有解密密钥。状态输出已去除未实际检查的集群哈希一致性声明和错误的 AES-CBC 标记。
- 移除了传入新旧明文密钥的旧轮换分支。使用 secrets-encrypt rotate-keys，或依次执行 prepare、rotate、reencrypt。重写数据与切换密钥在同一事务提交。测试注入密钥状态写入故障后比较两条原始密文和主密钥，并核对正常轮换和重启后的读取。分阶段提升后必须先完成重新加密。另有在线轮换测试，在同一数据目录启动一次 CLI 轮换，同时经 API 循环写入和列出两条 Secret，轮换完成后再写入并重启回读。修复前已复现密文变化导致 PATCH 误报 409。轮换仅更新密文和密钥 ID 后，连续 40 次轮换和 480 次带版本条件的更新通过，另有检查验证数据库中的版本、全局序号字段及修改时间保持不变。未验证多个轮换客户端并发。复测命令为 `K3S_BIN=./build/k3s K3S_ROTATION_RUNS=40 python3 -B tests/cli_contracts.py`。
- 建表时直接定义节点字段，删除了启动时重复执行的 ALTER TABLE。加入令牌的时长参数统一使用 --ttl，默认 24 小时。节点名使用 --node 或 YAML 的 node-name，证书子命令使用 certificate。移除了 --node-name 和 cert 别名，以及没有实际效果的 --force、--etcd-snapshot-compress、--secrets-encryption。新库默认加密，现有库由 secrets-encrypt 管理。旧数据目录、旧令牌签名及旧命令行选项没有兼容层。

## 运行证据

运行 make verify 检查 k3s 的 6 个冻结模型和 25 个扩展模型。冻结模型检查 20 条不变量及 20 个变异，扩展模型包含 112 个变异。每个变异必须触发预期不变量的反例。扩展模型程序位于 tests/verify_cri.sh。参见[形式化检查记录](tests/formal_runs.txt)和[端到端运行记录](tests/e2e_runs.txt)。

| 环境 | 检查 | 结果 |
|---|---|---|
| macOS ARM64 | knix 架构约束，krun make test，k3s make test build | 通过，含 OCI 6/6 和 k3s 4/4 |
| Linux ARM64，OrbStack | kubectl、server 和 agent，真实 Alpine 3.10 | 连续 3 轮通过，每轮结束 Pod、容器和沙箱均为零 |
| Linux ARM64 和 x86_64，后者使用 QEMU 独立内核 | SIGTERM 默认退出、处理器、忽略，CRI、Pod 网络、k3s 实时调度与回收 | 通过 |
| Windows x64 和 ARM64 | krun 交叉编译 | 通过，未验证运行 |

- Linux ARM64 和 macOS ARM64 的本地发布包分别解包运行，均通过托管网关、真实静态客体、端点借用、互斥和崩溃恢复。K v0.6.0 的 proc_kill 同时向进程组及其组长发送 SIGTERM。默认处理器收到第二次信号会直接终止进程。Linux 的旧网关在第 42 次双信号测试中以 -15 退出并留下套接字。托管网关现用 sig_atomic_t 记录停止请求，交由主循环完成清理。修复后在 Linux 和 macOS ARM64 上分别运行 KRUN_BIN=$PWD/build/runtime/krun python3 -B tests/gateway_stop.py，各通过 100 次。另用 Linux 非优化构建连续通过三轮完整的托管运行时测试。强制终止时仍需在下一次启动处理残留套接字。
- kstack/platform/managed 使用更新后的 k3s 依赖锁单独构建。在 macOS ARM64 用发布包对应的 krun 和 knix 运行 managed_e2e 与 managed_identity_e2e，20 项通过，含只读模型挂载、创建后丢失归属标签、镜像身份不符、清理确认丢失和并发 worker。此独立消费方的测试未计入 k3s Linux 行覆盖率。
- Linux ARM64 通过自定义 CA 轮换后按 DNS 和 IP 备选名称进行真实 mTLS 访问。快照测试核验分类保留、列表排序、还原后的 SQLite 完整性与 Secret 数量。密钥轮换测试向临时数据库注入 8 种损坏的密文封装，覆盖认证前和认证后的解码失败，并逐条比对所有 Secret 与加密状态表，确认回滚。加入令牌测试覆盖不同有效期、列表隐藏明文、撤销和重复删除。
- k3s 的实时测试覆盖节点未就绪时拒绝调度、恢复后调度、日志、ExecSync、清理失败重试。kubectl 套件使用同一个 krun 上的两个逻辑节点，校验 kubectl auth can-i、kubectl exec 的挂载数据、输出、错误流及退出码 7、PVC 跨容器持久化、DaemonSet、Job、CronJob、Ingress、Service 代理、NodePort、滚动更新后的两个新副本、缩容到一个副本后的响应、CAS、快照和证书轮换等。测试预载本地导出的 ARM64 Alpine 3.10，使用 K3S_ALPINE_TAR。上游套件已通过 krun 在线拉取 BusyBox、pause 和 dnsutils。macOS 上该镜像的 BusyBox 被 knix 的 AArch64 ELF 校验拒绝，保留原有隔离检查。上游 v1.37.3+k3s1 的 11 个清单已下载到 build/upstream，K3S_GO_ROOT 可指定清单仓库根目录。已修复 kubectl auth can-i 的 Protobuf 解码。本仓库的 8 组清单对照测试已在 Linux ARM64 通过，覆盖 BusyBox 两副本轮询、dnsutils 的 getent 正反例、socat 的 fork 和 socketpair、12 个 Pod 的扩缩与回收。预载真实镜像和从空镜像库在线拉取两种模式均通过。此前从空库拉取 dnsutils 时，多层下载总耗时超过单个 Pod 的 360 秒等待期限，测试失败。最终覆盖率采用已核对 12 个 blob 摘要的镜像缓存，每轮复制到新的私有目录。冷拉取和缓存复测时 kubectl 均曾提示 watch 提前结束，测试随后完成，仍需验证长连接恢复。测试复用上游 YAML，未运行上游完整 Go 测试代码。第七组检查 NetworkPolicy 数量、Traefik 选择器、策略方向、端口和协议，未验证流量阻断。
- krun/tests/pod_network_e2e.py 直接通过 CRI 验证同端口隔离、跨 Pod TCP/UDP、回环拒绝、临时端口、hostPort、WebSocket PortForward、停止后重绑、旧令牌及 IP 复用。该测试使用静态 musl ELF。
- k3s 原 6 个冻结模型的 20 条不变量通过。冻结基线保留历史名称和代码锚点。新增 CriCleanup 在两种规模下通过，删除 UID、节点、版本检查分别发现反例。模型只覆盖延迟确认时的一次替换，并假设清理确认来自可信代理。NamespaceCleanup 在两代命名空间、每代 2 和 3 个 Pod 的配置下遍历 97 和 653 个状态，检查名称保留、无孤儿、无上一代对象及弱公平条件下最终释放。提前释放、接受旧回执、遗漏对象清理及终止后继续插入文档四个变异均产生预期反例。SecretRotation 在单个轮换客户端、加密开启、3 个抽象密钥、2 和 3 条记录的配置下遍历 651 和 2,475 个状态。覆盖旧密钥、提前提交和中止后写入部分结果均触发不可读反例。模型还跟踪 1,800 和 8,100 字节两种固定载荷长度，截短大记录会违反 PayloadLengthsPreserved。模型不验证密码算法或字节内容。
- Secret 轮转在同一 SQLite 事务内保存行号列表，逐行读取完整密文并复用读写语句。有效载荷沿用 API 序列化后的 8,100 字节上限。CLI 真实用例逐字节验证大记录在单步轮转、分阶段轮转及关闭后重新启用加密时保持不变。外置 KEK 模式拒绝关闭加密和 Raft 密钥同步。SecretRotation 另检查提升新密钥时旧 DEK 的封装必须保留到重加密提交。
- NodeLifetime 在同名节点的两代和三代实例下分别遍历 31 和 72 个状态。模型允许旧请求延迟到新实例完成注册后才处理。去掉调度提交、删除前清理、令牌撤销、访问 UID 或心跳复核中的任一检查均产生反例。每代抽象为一个有效凭据，多个引导令牌竞争由真实 TLS 测试覆盖。
- ContainerIdentity 分别遍历 239 和 633 个不同状态。模型检查非 root 要求、组与用户的关联、显式 UID 0、容器覆盖 Pod 默认值，以及传递至 Exec 时的身份一致性。6 个变异均触发预期反例。模型中的镜像默认值为有限抽象，实际字段编号和进程凭据由 CRI 与客体测试验证。
- ProxyRelay 对两个方向分别建模。每个方向传送 2 或 3 个符号时，分别遍历 49 和 100 个不同状态。假设连接正常且读写最终可继续，检查按序交付、缓冲区排空后半关闭和最终完成。覆盖未发送数据、短写丢尾、提前关闭、联动关闭两个方向，4 个变异均被发现。模型未模拟超时、异常断开和操作系统缓冲区大小。
- PodObservation 在 2 和 3 个可选容器标识、地址取值下分别遍历 47 和 94 个状态。模拟首次观察直接进入终态、首次运行、延后补齐地址、退出、CRI 明确返回 NotFound、通信失败和写入回滚。允许终态缺失容器标识、移除版本或容器标识检查、接受不一致的退出码、把通信失败当作丢失、回滚后仍推进版本、遗漏事件，七种变异均被发现。模型假设一次固定的 Pod 与节点绑定，忽略其他对象写入产生的修订号间隔。节点替换和删除由其他模型单独检查。
- PkiPublication 在一代和两代密钥下分别遍历 131 和 11,260 个状态，模拟逐文件替换中断、单个文件损坏、目录丢失和重新启动。忽略目录或 kubeconfig、跳过 CA 或任一叶证书配对校验，五种变异都触发反例。模型假定签名校验正确、每个文件替换原子化、写入串行，未证明密码算法实现或进程崩溃后的自动恢复。
- DeploymentWrite 在 2 和 3 个子对象槽位下分别遍历 762 和 1,959 个状态。限制为两代同名父对象、每代最多三个版本、最多八次计入模型的提交。分别移除 UID 或版本检查、遗漏终止标记、丢弃待清理对象、部分回滚、漏记子事件，六种变异均触发预期反例。模型将清理结束抽象成释放槽位，检查提交边界的安全性。SQL 实现和最终清理进度需单独验证。
- SandboxReceipt 在 2 和 3 条沙箱记录下分别遍历 64 和 256 个状态，验证只接收完整清单中唯一匹配节点、请求标识和 Pod UID 的沙箱。去掉任一归属条件、接受部分清单、接受多条结果或拒绝唯一可用结果，六种变异均产生反例。模型假定运行时如实返回标签。
- KrunConnection 在 2 次和 3 次连接上分别遍历 108 和 204 个状态，检查请求只投递到当前连接已确认的 krun。三个变异分别放宽身份判断、向替换后的端点发送请求和沿用旧的检查结果，均产生反例。模型假设对端如实报告版本。
- PvcReclaim 对同名卷的 2 代和 3 代分别遍历 24 和 78 个状态。验证使用中的卷和同名新卷不会被回收，未完成的工作不会丢失。4 个变异均触发预期反例。模型假定删除和入队原子提交，不保证文件系统操作最终成功。
- RecoveryIdempotency 检查两个调用方竞争同一个持久化容器时的执行次数、绑定、事件与容器保留，遍历 92 和 125 个状态。RecoveryBinding 检查 Created、Running 和三个退出码下的恢复，遍历 42 和 56 个状态。FirstNotFound 检查首次观察前容器消失时的停止和重试，遍历 15 和 22 个状态。三者共 12 个变异均产生反例。
- 同一 server 内，后台与手动协调通过 `ServerCtx.kubelet_owner` 的原子 owner lease 串行化，覆盖库存读取、postStart、状态提交及运行时端点投影。重叠请求仍执行控制器和调度逻辑，跳过本轮 kubelet 和运行时投影，并在 `/k3s/reconcile` 返回 `kubelet_skipped=true`。检测该竞态的真实回归用例为 `tests/overlap_start.py`。
- StartReceipt 在启动次数上限为 2 和 3 时分别遍历 19 和 28 个不同状态。模型允许延迟提交与重试竞争，也允许第二轮本地协调从库存恢复。绕过库存检查、丢包后直接清理、补报冲突后误删、允许第二轮在首次启动尚未提交时接管均触发反例。模型假设分配关系固定、运行时库存持久且可准确读取。未证明多节点竞争接管或客体副作用恰好发生一次。
- WorkerScope 在 2 和 3 个节点下遍历 220 和 656 个状态。读取按身份过滤，写入绑定凭据和目标节点，确认 Pod UID 与版本。11 个变异均产生反例，涉及读取过滤、凭据撤销、身份、节点、UID、版本、调度阶段、删除标记、命名空间状态、引用是否存在和引用来源。模型以每次请求的准入为验证时点，未模拟在途撤销。
- ServiceListener 模拟两个不同的 UID 与一到两个端口，分别检查 95 和 709 个状态。允许数据库、监听器、排队连接的所有权不同步。移除互斥、只查现有服务或用当前套接字代替连接 UID 均触发反例。模型没有模拟内核 TCP 或文件描述符耗尽。
- tests/verify_api.py 用 Z3 检查 9 种单位下容量计算的溢出边界和向上取整结果，并验证列表筛选每一步只向已读区间写入、保持已有前缀和未读后缀、将命中项追加到正确位置。四个变异均有反例。模型从已解析的正整数和单项匹配结果出发，未覆盖字符串解析器或编译器。
- tests/verify_poly1305.py 校验源码中的乘积系数，用 Z3 检查三轮进位、非负 58 位中间值、模约简、拆装以及 128 位掩码加法，并检出三个算术变异。测试比对 [RFC 8439 第 2.8.2 节](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2) 与 tests/aead_vectors.py 独立实现生成的 1,024 组样本。这些检查不证明整个 TLS 协议、编译器或侧信道安全。
- NodeWrite 在上限 2 和 3 下分别遍历 78 和 3,009 个状态。模型允许读取后发生续租或同名节点替换，检查写入新鲜性、调度开关与配对标签同时提交、事件与成功操作一一对应。移除 UID 或版本约束、单独漏写标签、丢失事件，四种变异均被发现。模型只模拟一名管理员与竞争写入者，假设数据库原子提交。
- InventoryRead 在 2 和 4 个候选 ID 下遍历 35 和 275 个状态。模型允许 SQLite 在第一行前、行之间或最后一行之后报错。分别放开回收、补副本和发布清单的成功条件，三种变异均产生反例。模型假定单次读取使用一致快照，未建模读完后发生的并发写入。
- GatewayOwner 在两种规模下分别遍历 156 和 1,896 个不同状态。检查目录与套接字互斥、只停止自有子进程、外部网关存活，以及弱公平假设下最终停止和发现退出。模拟重复停止信号和清理阶段，检查在弱公平条件下最终完成清理。五个安全性变异均产生反例。模型假定内核锁可靠，重复信号只针对托管网关的正常关闭，未建模 SIGKILL 后的文件系统状态。
- MetadataWrite 对两种规模分别检查 82 和 1,704 个不同状态。模型包含读后并发写入、标记删除、同名重建、事务中止和提交。去掉 UID、版本、删除标记检查均触发 Fresh 反例，遗漏事件触发 OneEvent 反例。模型假设 SQLite 事务原子，未模拟磁盘故障。
- knix 的 knix_sandbox_net 模型遍历 1,086 个不同状态。tests/formal/check.sh 在从生成代码提取的契约和控制器模型上检查 712 项性质，31 个可达性目标均命中，移除标准输出授权检查后找到反例。旧模型在进程数 17 时与当前 64 槽进程表不符。更新后检查了 16、64 和越界值 65，Linux ARM64 实际执行测试也检查了这三项和 17。这里验证的是授权字段和模型约束，未证明同时运行 64 个进程时的所有调度行为。
- krun 的 18 个 TLA+ 模型、19 项 CBMC 证明及 19 个对应变异、ABI 的 ASan 和 UBSan 检查通过。PodPortLease 遍历 3,334 个不同状态，3 个变异均被发现。PodRoute 遍历 636 个不同状态，2 个变异均被发现。PullLifetime 遍历 16 个不同状态，4 个变异均被发现。该模型假设轮询、启动和回收得到公平调度，未建模 DNS 或内核调用永久阻塞。假定内核文件锁、退出释放和目录操作可靠。上述有界结果不能推导出完整实现已获得证明。

- CriStreamBuffer 对两条各容纳两个字节的流遍历 294 个状态，验证增长边界、读取范围和重置后前缀隔离，检出三个变异。它只建模缓冲区的索引和有效数据。真实 CRI 测试在 Linux 和 macOS 上交错发送 32 条流，检查第 33 条被拒、重置后重用、头部分片、分段 DATA、过短或多余字节和 256 KiB 边界。
- 上游清单测试有一次在第一套等待 API 就绪时超时，临时目录被清理，未能确定根因。失败时现在会输出该套服务日志。单独重跑覆盖率后八套通过。当时 kubectl 曾记录短 watch 提前关闭的警告，后续修复和复验见下文。

## 性能

> [候选版 5d6d2f8](benchmarks/5d6d2f8-linux-arm64/README.md) 的 TLS 工作线程从 2 个按需增长至 16 个。Linux ARM64 默认空闲 RSS 为 50.42 MiB，单独设置 `GLIBC_TUNABLES=glibc.malloc.hugetlb=0` 后为 13.92 MiB。三轮 GA 和 32 项 Z3 检查通过，Conformance 尚待复验。

> [f3eff61 的 Linux ARM64 验证](benchmarks/f3eff61-linux-arm64/README.md)覆盖双 TLS 监听、五组企业场景及三轮 krun GA 测试。TLS 工作线程等待通道投递。空闲 RSS 仍超过 94 MiB。多节点测试在同一主机上运行。

基准和覆盖率使用 Linux ARM64 独立编译的 k3s。对照样本记录控制面二进制摘要。发布包由固定版本的 K 编译器通过 k build 生成，和基准构建的控制面摘要不同。已逐字节比对 Linux 发布包和基准程序所嵌入的 krun、knix 和引导文件，运行时摘要均为 `6645a7a9fdfb421646035af4a0d22abdc0f8236e70017bd58e3e8c772851d499`。

以下 SHA-256 标识实际测试的内嵌文件。构建后 knix 工作区的后续改动未计入本轮结果。

| ARM64 平台 | krun | knix |
|---|---|---|
| Linux | `395c8524ea7cd9f395b0853ffe7a4397b0172ab56af6949dc55cab441be3f154` | `01f2fb4a842a4ab8247fb97f07ef82d0bcef292a36cce0cbdacd1ddb652b14ab` |
| macOS | `624768520710f42df929138a11585590d8bfa846c1e58cdecd9555aa424f0479` | `e9c3ab752422eab9eec225d58ec2acf5c9cbb652cbf0720e5fc26754ea687e22` |

### k3s 控制面

同一 Linux ARM64 环境，基线 19cd4d6 和当前工作树均以 K --standalone -O2 和 cc -O2 构建。两版都显式指定不存在的运行时套接字，使用独立数据目录、TLS 1.3 双向认证和本机回环。8 轮交替顺序，每版共 24 次启动。测试未固定 CPU，存在调度噪声。启动计到首次读取命名空间成功，吞吐和 RSS 取各轮中位数。原始数据含二进制摘要，见 benchmarks/control-plane-linux-arm64.jsonl。

| 指标 | 原版 | 当前 |
|---|---:|---:|
| 启动中位数，毫秒 | 46.45 | 42.60 |
| 空闲 RSS，MiB | 26.51 | 13.00 |
| 新建 TLS 读取，QPS | 175.55 | 196.20 |
| 长连接读取，QPS | 5814.85 | 20166.40 |
| 8 并发读取，QPS | 7867.20 | 12003.95 |
| 创建 ConfigMap，QPS | 3397.55 | 7390.10 |
| 读取 ConfigMap，QPS | 7073.90 | 20630.70 |
| 列出 ConfigMap，QPS | 847.15 | 3688.35 |
| 创建 Secret，QPS | 4176.95 | 11640.90 |
| 读取 Secret，QPS | 6945.40 | 19170.80 |

启动中位数下降8.3%，首次请求轮询间隔为 10 毫秒。空闲 RSS 下降51.0%。初版 UDP 线程会复制预分配的 256 个 SQLite 连接槽及其语句缓存，空闲 RSS 曾达 53.95 MiB。改为按需分配并复用关闭的槽位，仍保留 256 个连接的上限。8 并发读吞吐上升52.6%，长连接读取上升246.8%，ConfigMap 创建上升117.5%，ConfigMap 列表上升335.4%，Secret 创建上升178.7%，Secret 读取上升176.0%。当前版长连接读取各轮从 18,663.8 到 20,857.6 QPS。八轮中，当前版 8 并发读取、ConfigMap 创建和 Secret 读取吞吐分别有 0、0、0 轮低于同轮基线。8 并发读取原版为 7,425.3 至 8,340.2 QPS，当前版为 10,571.0 至 12,808.5 QPS。尚未隔离 CPU 调度与存储延迟的影响。这些结果不含 Pod 启动、节点就绪和运行时进程开销。

    python3 -B tests/bench_control_plane.py build/linux-cri/original build/linux-cri/k3s --reference-flag kiri-socket --rounds 8

### k3s 真实 Pod 生命周期

Linux ARM64，8 轮交替顺序，每轮连续提交 4 个 Alpine 3.10 Pod，分别核验唯一日志、存活数量和删除后库存归零。两版均提前导入同一镜像。19cd4d6 连接预启动的 Kiri 0.3.2，使用官方 kiri-lite_0.3.2_arm64.deb，包 SHA-256 为 4007562e027ffd643a2be12a2c0eb84503af01a6568988f0d4638d7f5c741056。仅使用 Docker CLI 导入镜像并检查 Kiri 的库存。当前版从新目录启动内嵌 krun 和 knix。原版证书缺少 AKI，对照客户端统一校验证书链和主机名，未启用 OpenSSL 严格扩展检查。二进制从 1,371,096 增至 3,351,224 字节。中位数如下，原始记录见 [JSONL](benchmarks/pods-linux-arm64.jsonl)。

| 指标 | 原版 K + Kiri | 当前 K + krun + knix |
|---|---:|---:|
| 节点 Ready，毫秒 | 26.35 | 31.90 |
| 提交至全部 Running，毫秒 | 108.78 | 112.30 |
| 提交至全部日志可读，毫秒 | 110.65 | 125.71 |
| 删除至列表清空，毫秒 | 4124.26 | 99.24 |
| 空闲 PSS，MiB | 32.58 | 11.48 |
| 4 Pod PSS，MiB | 34.53 | 27.02 |

本轮 8 对样本中，四个 Pod 全部达到 Running 的中位时间增加3.2%，负载 PSS 减少21.8%。删除时间包含等待容器退出，不能直接作为执行引擎速度指标。

krun 原先每次处理 HTTP/2 数据时为 32 条流清零 8 MiB 消息缓冲区，启动容器时监督进程会继承这些页。改为按已接收片段的末端位置增长，复用时清零有效长度。高编号流仍可能拉高容量，单条流的 256 KiB 上限保持不变。在[此前单独的两轮逐进程采样](benchmarks/stream-buffers-linux-arm64.json)中，四个 Pod 下 krun 合计 PSS 从约 45 MiB 降到 3.5 MiB。knix 和 knix-bootstrap 二进制未变，两者合计仍占约 30 MiB。该组内存诊断与上表的八轮对照独立。

PSS 汇总控制面和对应运行时进程树，不包含内核成本。轮询间隔 10 毫秒。原版逐容器请求 stop?t=1，停止语义与超时影响删除耗时。该对照无法单独归因于 knix，也无法推断真实业务密度。Kiri 与 Docker CLI 对照脚本及临时包现已从工作区与构建缓存中清理，上述表格与 JSONL 仅作为历史基线存档保留。

### knix 加载 ELF 的内存占用

Linux 上，工作进程接管客体地址空间后，监督进程清空加载镜像和初始栈的临时缓冲区，并向系统归还空闲页。成功替换进程镜像后也归还临时页。给动态 ELF 追加 8 MiB 未映射数据，旧版首次启动的监督进程匿名内存从 2,012 增至 10,204 KiB。新版在严格集成测试中从 1,536 增至 1,548 KiB，经过 execve 后两次均为 1,420 KiB。两条路径都校验客体捕获 SIGTERM 并返回 42。SQLite、Git 等 15 项应用测试均通过。

[四轮交替对照](benchmarks/knix-staging-linux-arm64.json)使用同一版 k3s 源码、相同的 krun、knix-bootstrap 和 Alpine 镜像。四 Pod 运行时，knix 监督进程合计 PSS 中位数从 23.40 降至 6.36 MiB，整个进程树从 44.61 降至 26.99 MiB，降低 39.5%。全部达到 Running 的中位时间从 114.32 变为 117.33 毫秒。这两版 knix 之间还包含 ARM64 系统调用错误码、离线套接字和虚拟文件读取修复，不能将所有差异归因于释放临时页。

复测时分别提供两版内嵌运行时的程序及对应运行时目录。脚本验证两版使用相同的网关及启动器，逐个检查 Pod 日志，删除后核对 CRI 库存归零。

    unshare --mount --net --pid --fork --mount-proc bash -ec 'ip link set lo up; python3 -B tests/bench_knix.py "$@"; wait' bash "$BEFORE" "$AFTER" "$BEFORE_RUNTIME" "$AFTER_RUNTIME" build/fixtures/alpine.tar

### 上游 Go 版对照

在 Linux ARM64 用户、网络、挂载和 PID 命名空间内运行。使用经发布摘要校验的上游 v1.37.3+k3s1 ARM64 二进制。Go 版关闭 agent、CoreDNS、Traefik、ServiceLB、local-storage 和 metrics-server。K 版指定不存在的 CRI 套接字。每版各三次空目录启动，最后一次运行 API 测试。该历史测量见 benchmarks/upstream-linux-arm64-historical.json。对照仅描述两套实现的控制面行为，功能范围、请求校验和持久化语义存在差异。

| 指标 | Go 上游 | 当前 K |
|---|---:|---:|
| 启动中位数，毫秒 | 896.10 | 21.90 |
| 空闲 RSS，MiB | 348.39 | 12.21 |
| 新建 TLS 读取，QPS | 529.50 | 188.90 |
| 长连接读取，QPS | 3827.10 | 19575.80 |
| 8 并发读取，QPS | 8851.60 | 11685.20 |
| 列出 ConfigMap，QPS | 2101.50 | 3506.70 |

    bash tests/bench_isolated.sh build/linux-cri/k3s build/upstream/k3s-arm64

### krun 执行开销

一次重复测量中，broker 请求 16 返回退出码 139。原始错误缺少版本标识，无法归因。测试现在报告版本和样本序号。之后连续三轮与 Linux 测试并行的复测和一轮单独复测均通过，下表使用最新一轮 100 个样本的复测。此次失败没有计入延迟分位数，原因仍待确认。

macOS ARM64，基线 e537f90。两个版本调用同一个 knix，执行相同静态 musl Linux ELF，核对输出和退出码。每个版本预热 5 次后交错采样 100 次，单位毫秒。当前 CLI 使用 macOS 发布包内嵌的 krun。原始样本位于 [benchmarks/knix-macos-arm64.jsonl](benchmarks/knix-macos-arm64.jsonl)。

| 场景 | 原版 P50 | 当前 P50 | 原版 P95 | 当前 P95 |
|---|---:|---:|---:|---:|
| CLI 启动与执行 | 13.892 | 13.990 | 17.158 | 18.476 |
| 常驻 broker 执行 | 10.161 | 1.700 | 14.600 | 2.698 |

CLI 启动与执行的 P50 上升0.7%，P95 上升7.7%。常驻 broker 执行的 P50 下降83.3%，P95 下降81.5%。单次对照不足以判断稳定收益。macOS 本次运行 cri_soak_chaos.py 的 9 组均通过，拉取时的 30 次 Status 采样 P99 为 0.19 毫秒。此前四轮分别为 0.17、0.25、0.20 和 18.82 毫秒。并行编译时曾有一次 36.45 毫秒超过 25 毫秒门限。复测命令在 krun 仓库执行。

    make OUT=build/managed/batch build/managed/batch/krun-vm
    cp ../k3s/build/runtime/krun build/managed/batch/krun
    python3 -B tests/knix_execution_e2e.py --build build/managed/batch --reference build/reference-e537f90 --knix ../k3s/build/runtime/knix --samples 100

## API 审计发现

一次写请求需要同时满足三个条件。目标对象的身份和版本仍匹配，持久化结果能由 GET 和列表读回，失败时不推进版本或留下事件。五类资源原先共用只读路径的 PUT 和 PATCH 已拆出写入步骤。更新前校验请求，写事务按 UID 和版本限定目标行，Pod 还检查删除标记。对象、全局版本和事件同事务提交。测试在事件插入时触发 SQLite 中止，检查回滚后重试只产生一次版本增长和一条事件。测试也覆盖同名重建、过期版本、重启回读和两次提交相同的上游 PVC 清单。

| 风险 | 源码证据 | 影响 |
|---|---|---|
| CRI 就绪 | 测试从私有目录暂时移走 knix，另用 Unix 套接字中继修改真实 Version 响应中的运行时名称或中断 Status | check-config 对三种故障均失败。恢复同一 knix 后 doctor 成功 |
| 租约与调度 | 对真实注册的节点等待 1 秒租约过期，分别注入节点更新和事件插入失败，再重试 | 节点只产生一条 NotReady 事件，续租保留 UID。另测调度绑定零行更新后 Pod 保持 Pending |
| 配额与 Job | 对 Pod、Secret、ConfigMap、PVC 设置单项配额。Deployment、DaemonSet 和 Job 在配额满时均记录 FailedCreate | 真实客体以 7 退出且 backoffLimit 为 0 时，Job 进入 Failed，继续协调后仍只有一个子 Pod |
| WebSocket Exec | 标准输出、标准错误和状态共用分帧函数，每帧至多 16 KiB 数据。验证回环 HTTP 和 mTLS 两条路径 | 逐字节读回 32,769 字节标准输出和 16,509 字节标准错误，核对退出码 7 和正常关闭帧。非法命令编码被拒绝 |
| HTTP 消息边界 | Ingress 与 API 共用 request_frame，拒绝重复长度、冲突编码和不完整请求体。转发时去除原传输编码，按解码后长度重建请求。错误响应从正文计算长度 | Linux 和 macOS ARM64 实测 128 KiB 定长与分块请求、只转发首个请求、无路由 404、后端不可达 502。暂不支持请求尾部字段和协议升级 |
| NodePort 数据完整性 | 原实现仅读取一次客户端数据。现在两个方向各保存最多 16 KiB 待写数据，缓冲排空后再传递半关闭。测试客体等待 EOF 后原样返回二进制流 | 双端 128 KiB 回显通过，空端点返回 503。仍受 4 个服务转发工作协程和 30 秒空闲超时限制 |
| SQLite 提交失败 | 测试用延迟外键约束让 outbox 插入成功而 COMMIT 失败，核验失败前后全部资源、事件和版本。另测加密状态缺失及开关与密文不一致 | 回滚后同名创建成功，异常状态下 Secret 查询失败，恢复密钥表后读回原值 |
| 容器身份 | Pod 与四类控制器逐字段合并并保存安全上下文，容器设置优先。CRI v1 使用 [ContainerConfig.linux 和 LinuxContainerSecurityContext](https://github.com/kubernetes/cri-api/blob/v0.37.3/pkg/apis/runtime/v1/api.proto) 的标准字段。远端 agent 记录为 405:100，启动、Job 和双路径 Exec 在客体内检查实际与有效 UID、GID | 仅接受 0 到 2147483647。单独给 UID 时 krun 采用同值 GID。非 root 要求明确的正 UID。拒绝单独给 GID、特权、宿主命名空间、允许提权和未支持的安全上下文字段。旧库缺少执行身份，server 拒绝启动，需使用新库从原始清单重建 |
| Pod 运行状态 | 本地 kubelet 和独立 agent 共用 cmd_update_pod_status。事务内检查 Pod UID、节点及 UID、对象版本和删除标记。启动后只有原 32 位小写十六进制容器 ID 可以补齐空 IP 或上报退出。每次成功写入同时推进资源版本、集群修订和一条持久化事件 | 实测客体退出 7、延迟补齐 IP、事件落库失败回滚、移除沙箱及重复调谐。API 在 state.terminated 保留原容器 ID、退出码和消息。仅在 ContainerStatus 明确返回 NotFound 时合成失败码 137，该值无法证明进程死因。通信失败保留上次状态 |
| Deployment 写入 | PATCH 使用 metadata.uid 和 metadata.resourceVersion 表达前置条件。副本数和模板更新共用一次版本比较、一次修订和一条事件。控制器创建 Pod 前在写事务内复查父对象 UID、命名空间、版本及模板哈希 | 旧快照创建返回 409。删除时每个活动子 Pod 进入终止状态并保留清理标记。父对象和子对象各自产生事件，共用一次集群修订 |
| 存储失败 | tests/write_transactions.py 通过 HTTPS 请求和 SQLite 触发器模拟更新被跳过、第二个子对象写入失败、父对象删除失败、事件丢失及端点残留。失败前后比对资源、事件和全局版本 | Service、ConfigMap、Secret 和 Deployment 同名重建后拒绝旧身份删除。修订分配使用 UPDATE RETURNING，要求 SQLite 3.35 或更高版本 |
| 元数据写入范围 | Pod、Service、DaemonSet、PVC、Ingress 允许通过 PUT 替换或通过 PATCH 合并 labels、annotations。标签和注解序列化后分别限 511 和 4,095 字节 | 修改 spec 或 status 返回 422。字段子集不支持完整的战略合并语义 |
| 配置写入范围 | ConfigMap 和 Secret 支持 data 替换、按键合并和 null 删除。Secret 支持 stringData 覆盖，创建和更新在写事务内选取数据库密钥，读取用单条查询取得密文和密钥状态 | 重复 POST 及过期 UID 或版本返回 409，更新不存在的对象返回 404。未实现 ConfigMap 的 binaryData、Secret 的 immutable 和这两类对象的标签更新 |
| 发现场景覆盖有限 | k8s_router.k 的 OpenAPI v2、v3 只提供最小结构，Pod 和 Deployment watch 最长等待两秒且没有历史事件日志，ReplicaSet 列表由 Deployment 合成 | 不能推断具备完整校验、持续 watch 和独立 ReplicaSet 控制能力 |
| 节点写入 | 更新和删除按节点 UID 和版本提交。标签、调度开关、版本与事件共用一次事务。API 拒绝修改运行时身份标签。测试通过 SQLite 触发器注入写入失败、零行更新和事件落库失败 | 已验证续租保留字段和同名重建后旧请求被拒。已验证首次注册失败回滚、撤销失败回滚和同名重建后旧令牌失效 |
| 节点边界 | 独立 agent 通过受限接口取得 envFrom，按 ConfigMap、Secret、显式 env 的优先级从低到高合并。仅支持该顺序且每种引用最多一项。远端挂载参数仍为空，共享数据依赖本地路径 | 不可把本轮双节点结果用于独立宿主部署承诺 |
| 加密边界 | SecretEncryptionAtRest 抽象正确、缺失或错误的 KEK，区分逻辑 DEK 和落盘封装 | 默认兼容模式和历史快照仍有同库解密风险。模型不证明底层密码算法或宿主安全 |

## 节点容量与绑定

旧版 DaemonSet 在筛选目标节点时将负载传为零，写入 Pod 时只核对节点 UID。测试把单节点容量调为 1，运行一个普通 Pod 后创建 DaemonSet，旧版仍然创建了第二个 Pod。新版在 BEGIN IMMEDIATE 事务内重新读取节点和占用数，调用与普通 Pod 相同的 pod_schedule，核验 UID、租约、就绪状态、调度开关和剩余容量。绑定事件与创建事件一起提交。普通调度器继续在 UPDATE 时核对当前容量。Node API 的 capacity 和 allocatable 从节点记录读取，默认均为 110。

tests/sqlite_failures.py 通过第二个 SQLite 连接修改测试节点容量，再用 HTTPS 分别触发两条调度路径。满载或统计失败时，DaemonSet 不创建子对象，普通 Pod 保持 Pending。恢复后两个场景分别达到 Running，回收后核对容器和沙箱数量。另一组用例把已保存的 Deployment 镜像名或端口改为非法值，确认协调不会创建 Pod 或沙箱。

tests/verify_api.py 以写入串行、容量不变、初始占用合法为前提，用 Z3 验证两次绑定不会越过容量上限，读取失败不会新增占用。使用旧计数、允许等于上限时继续绑定、忽略读取失败这三个变异均产生反例。模型未证明 SQLite 实现或容量下调后既有负载的驱逐策略。

## 清单读取与回收

修复前，SQLite 游标出错会提前结束 Pod 清单扫描，调用方仍收到成功。对运行中的单 Pod 集群注入读取错误，旧版垃圾回收错误移除了仍在使用的沙箱。现在只有 SQLITE_DONE 表示清单完整。节点或 Pod 查询失败会中止本次调度，垃圾回收放弃删除。Deployment、DaemonSet 和 Job 查询所属 Pod 失败时跳过该对象，删除请求也不再使用残缺清单。测试在独立网关上验证错误发生后原容器及沙箱仍存在，下一次正常同步仍返回原 Pod 和容器 ID。

## 托管任务的独立覆盖数据

在 Linux 或 macOS ARM64 准备好同级 kstack/platform 的测试依赖、构建产物与本项目的 build/runtime 后，设置 K、PYTHON 和 PYTHONPATH 并运行 bash tests/coverage_managed.sh。脚本读取 Linux 服务端报告 build/live-coverage.json，在临时目录编译托管任务程序。Linux 使用 GCC，macOS 使用 Clang。两个编译器都可能把全局初始化计数映射到未调用的 CLI 代码。tests/managed_counts.py 只统计四个函数范围内的额外命中行，并验证函数入口计数大于零。输出写入 build/managed-coverage.json。

[Linux 计数](benchmarks/managed-linux-arm64.json)和 [macOS 计数](benchmarks/managed-macos-arm64.json)各通过 20 项。现已将 KStack 托管任务使用的只读固定镜像库接口（`start_scheduled_pod_checked`、`start_pinned_pod`、7 参数 `container_logs` 重载与 `pinned_image`）与 `k3s` 独立服务端路径解耦，保持 `kstack/platform/managed` 调用签名不变，并避免在独立 `k3s` 二进制中链接未使用的策略分支。Linux GCC 命中四个托管库函数全部 48 / 48 行（15 + 19 + 8 + 6），macOS Clang 命中全部 50 / 50 行（16 + 19 + 8 + 7）。Clang 编译生成的 C 时对标准库 frexp 和 UDP 接收参数给出了对齐警告，尚需独立验证。

Linux 托管任务使用隔离副本。配套 KMQ 和 KFS 的 CLI 在 K 0.6.0 下未通过借用检查，副本中将 args() 移至 main，传入 main_cli。KFS 使用 KBoot 已提交的子模块版本构建，主仓库提交为 dbff8c2ea29b61a6317ff2020e9d32f9401778a4。工作区的 kboot-http 会过滤显式 Content-Length，导致 KFS 对非空对象的 HEAD 响应长度为零。切换到已提交版本后独立 S3 发布、读取和缓存校验通过。未修改主工作区的 KFS、KMQ 或 KBoot。Linux 计数使用的 K3s 源码与服务端逐文件核对一致。

## 同端口服务更换

删除和重建 Service 的两次 API 请求之间，监听器轮询可能先看到空端口。`tests/proxy_contracts.py` 保留原有排队连接测试，并在私有测试库中以单次提交替换 Service UID，确保连续两次轮询在同一端口看到不同的所有者。旧 UID 无法解析端点，返回 503。新 UID 能找到真实客体，访问其未监听的端口时返回 502。测试等待新响应并检查响应体。

## CRI 创建和启动响应丢失

每次 RunPodSandbox 都携带独立的 `k3s.io/start-attempt`。收到有效沙箱 ID 时无需额外查询。传输中断或返回的 ID 无效时，k3s 读取沙箱清单并检查管理标签、节点名、节点 UID、请求标识以及 Pod UID 与元数据的一致性。只有唯一匹配才继续创建容器。清单读取失败或结果不唯一时，本轮停止，避免对未知沙箱执行清理。请求标识不跨进程持久化，沙箱创建后进程立即崩溃或清单同时不可用时，仍可能要等 Pod 删除才能回收未绑定的沙箱。

`tests/cri_reply_loss.py` 在独立的 Unix 套接字上转发实际 CRI 请求，逐个截断四种响应的最后一帧。RunPodSandbox 丢失响应时复用原沙箱。CreateContainer 丢失响应时回收已知沙箱再重试。StartContainer 或首次 ContainerStatus 丢失响应时保留容器，通过下一轮清单恢复原 ID。测试核对真实网关审计记录、终态退出码 7 及删除后的空清单。另一次同时截断 RunPodSandbox 与 ListPodSandbox 响应，确认当轮保留 Scheduled、没有创建容器，删除 Pod 后回收唯一沙箱。macOS ARM64 的 `tests/local_start_recovery.py` 另通过 17 个本地恢复场景，涵盖并发写入、删除与恢复竞争、清单歧义和终态绑定。另用 `tests/start_counts.py` 和 `tests/start_ack_loss.py` 在一次性源码副本中记录网关与客体行为。四组竞争和十组故障场景均通过。八个并发调用方对同一 Created 容器发出八次启动请求，网关接受一次，观测到一次 fork 和一次客体 main 入口。

## 覆盖率与剩余工作

Linux ARM64 上运行 RUNS=1 make coverage，K3S_GO_ROOT 默认指向同级 k3s-go。生成报告后执行 100% 检查。可单独使用 python3 -B tests/coverage_live.py --check build/live-coverage.json 核对文件清单、源码 SHA-256、两套测试、计数一致性和漏测行。本轮从第一性原理移除了 `/etc/rancher/k3s/k3s.yaml` 旧兼容路径、`commit_uow` 冗余调用方样板与不可达分支、以 `CoreResource`/`MetaResource` 枚举替代运行时字符串表名校验、去重接口层与领域层重复校验，并解耦了 KStack 专用只读镜像重载。同时补齐了真实端到端与故障用例：原始非 HTTP 字节 Service 代理、本机 kubelet 在 CRI 不可达时保留 Terminating Finalizer、Scheduled Pod 缺少容器 ID 或退出码冲突时拒绝、短任务直接写入终态以及拒绝终态回退、禁用加密时明文 Secret 超限拒绝、损坏 Pending Pod 调度拒绝、DaemonSet hostPort 拒绝、以及 `gateway-fault` 下真实 TLS 1.3 写发送故障。只采集数据时运行 RUNS=1 python3 -B tests/coverage_live.py。交叉运行使用 zig cc -target aarch64-linux-musl -static -fPIE -pie -O2 tests/guest.c -o build/guest.elf 生成静态测试客体。GCC 对主程序、server、agent 和同一二进制的 CLI 子命令合并计数。本次在 Linux ARM64 上使用 K v0.6.0 编译，在独立目录中运行 `RUNS=1 python3 -B tests/coverage_live.py`。两套端到端测试命中 9,748 行，包含 Unix 套接字响应丢失测试。再用同一个 server.o 链接三份故障注入程序，分别验证随机源、SQLite 和托管网关及 TLS 写入，补齐 73 行。共命中 main.k 和 src/ 下 25 个文件的 **9,821 / 9,821 行（100%，0 行漏测）**。校验脚本还检查各故障组新增行不重复、百分比及总计一致。逐文件记录见 [覆盖率报告](benchmarks/coverage-linux-arm64.json)。分母不含编译器未映射的源码、vendor、krun 或 knix（且 `build_x509_p256` 中对已校验 P-256 密钥的确定性 RFC 6979 签名失败在数学上几乎不可达，保留单行防御性返回）。此前 `-O2` Linux 二进制在 OrbStack 上连续通过 3/3 真实集群 E2E 与 8/8 上游清单对照，每轮结束 Pod、容器和沙箱均为零。

1. **文件系统与网络**。Linux 根目录与挂载文件枚举通过，但 `ls -a /data` 仍无法读取挂载点的 `..`。macOS 静态客体的根目录枚举为空。已验证回环地址上 TCP 和 UDP 并行 DNS 请求。已验证重绑和排队连接的 UID 隔离。仍需跨主机 Pod 网段、远端服务、透明 ClusterIP 和独立运行时验证。
2. **执行与资源**。当前每个容器独立启动 knix，ExecSync 重新启动进程并共享快照。启动确认只到监督进程。尚需客体加载确认、沙箱会话、完整进程树计量和资源限制。RSS 采样可能漏掉短时峰值和子进程。Linux 监督进程目前将宿主取消事件统一作为 SIGTERM，尚未区分 SIGINT。
3. **一致性与身份**。有效令牌可被复制，尚无硬件身份认证。节点永久失联时仍需独立的隔离和清理流程，目前未提供强制移除。待验证主机断电、存储故障后的回收、远程日志与执行、远端卷传递和更多配置引用组合。应在多容器、init、sidecar 和完整重启策略下重复验证生命周期。
4. **交付与性能**。已验证单文件托管和同机四 Pod 样本。待验证真实业务镜像矩阵、SQLite WAL 长时压力，以及完整集群包含运行时的冷启动、吞吐、内存和密度。当前 Go 版对照仅覆盖控制面。

### 2026-12-15 本机发布候选验证

端点发布时按节点名、UID、Ready 和租约筛选 Pod。代理拨号前再次核对节点状态，避免选用快照中已失效的节点。端点地址按实际长度分配，消除了 1023 字节截断。EndpointLease 在节点代数上限 2 和 3 下检查发布与拨号条件，覆盖两次操作间节点失效或被替换的情形。模型范围止于拨号决策，无法保证后续网络可达性。

当前仅支持单容器 Pod。显式拒绝无法兑现的资源配置、非空 initContainers 和 ephemeralContainers，以及容器级 restartPolicy。未实现完整资源隔离或多容器生命周期。

本机 OrbStack 的两台 Linux 实例分别承担 x86_64 控制面与 ARM64 工作节点。OrbStack 的 x86_64 客户机在托管 CRI 就绪检查阶段失败，因此控制面禁用本地调度。两种架构的 knix doctor 均返回 runtime_probe=false，单靠该字段无法判定运行时是否可用。跨实例测试验证真实 hostPort 流量、节点租约到期摘除端点、失联期间新 Pod 保持 Pending，以及恢复后的节点和容器身份。物理主机故障、透明跨节点 Pod 网络、历史发行版迁移和完整上游一致性仍需分别验证。8 组上游清单对照仅覆盖选定场景。

在 macOS 仓库根目录使用 K v0.6.0、Zig 和带 GCC 的 krun-arm64、krun-x86 虚拟机。构建脚本需要同级 krun、knix 和 kcli 源码。可设置 K3S_ORB_BUILD 选择空的构建目录，同时传给构建脚本和双机测试。

```sh
K="$(command -v k)" bash tests/prepare_orb.sh
python3 -B tests/two_vm.py
```

在 ARM64 虚拟机的同一目录中，用默认构建路径运行以下命令。BASELINE 指向前一次构建的 Linux ARM64 二进制。升级测试对同一临时数据目录执行旧版、新版、旧版、新版四次启动，最后恢复第一份快照。每次停机后都检查 SQLite 完整性。

```sh
export K3S_BIN="$PWD/build/ga/arm64/k3s/build/k3s"
export KRUN_BIN="$PWD/build/ga/arm64/gateway" KRUN_KNIX_BIN="$PWD/build/ga/arm64/knix"
export K3S_GUEST_ELF="$PWD/build/ga/arm64/guest.elf"
python3 -B tests/upgrade_roundtrip.py "$BASELINE"
python3 -B tests/cluster_soak.py --replicas 110 --seconds 20
bash tests/soak_linux.sh
```

长测使用独立副本和 systemd 用户服务 k3s-local-soak，每 15 秒轮换一个 Pod，逐轮校验 Pod 与端点集合、CRI 数量和实际代理响应。日志见 `build/ga/soak-72h/log`。再次启动前需归档整个运行目录。终止可用 `systemctl --user stop k3s-local-soak`。仅当运行至少 259200 秒、正常退出、interrupted 为 false、remaining 为 0 且 integrity 为 ok 时，才算长测通过。

运行 `python3 -B tests/check_soak.py` 可校验固定的二进制摘要、轮换计数和终态。退出码 0 表示通过，1 表示失败，2 表示尚无完整结果。虚拟机中使用 `systemctl --user status k3s-local-soak` 区分运行中与意外中断。

控制面基准使用两个同版本的 Linux ARM64 优化构建，断开 CRI，交替顺序各测 4 轮。按每轮结果的中位数，8 并发读从 5,565 变为 5,882 QPS，ConfigMap 单项读取从 6,227 降至 5,089 QPS，冷启动从 32.8 增至 35.2 毫秒。虚拟机同时有其他负载，轮间波动较大，不能据此承诺吞吐提升或生产 SLO。见[原始测量](benchmarks/ga-control-plane-linux-arm64.jsonl)。

### 2026-12-15 本机补充验证

**SQLite 读取和性能。** ConfigMap 单项查询复用精确匹配的命名空间和名称，列表复用文本缓冲区。ConfigMap 及 Secret 的绑定失败和游标异常均返回错误，避免将读取失败解释为不存在或返回部分集合。故障测试分别覆盖两个查询参数、列表绑定、单行读取和首行后异常，随后再次读取并检查对象一致性。

[ConfigMap 专项数据](benchmarks/configmaps-linux-arm64.jsonl)比较了本轮改动前后的两个优化构建。每个进程写入 100 个对象，预热并核对每个对象，再在一条 TLS 连接上执行 2,000 次单项查询和 200 次列表查询。按轮次交替执行顺序。单独运行三组、共 24 轮时，单项读取中位数从 14,569 提高到 15,975 QPS，列表从 2,354 提高到 2,436 QPS。另有 8 轮与其他测试并行，单项读取从 10,313 降至 9,639 QPS，列表从 1,529 提高到 1,567 QPS。负载和调度会影响结果。复现时运行 `python3 -B tests/bench_configmaps.py "$BASELINE" "$K3S_BIN"`。

**历史版本。** 在 macOS 仓库根目录给 K 和 K3S_BIN 设置共享路径上的 Linux ARM64 编译器及当前可执行文件绝对路径，执行 `bash tests/legacy_matrix.sh`。脚本从 Git 导出四个 v1.37.4 至 v1.37.7 的 Kiri 标签，每次独立构建和启动。当前版本拒绝在旧库副本上直接建表，失败后表结构不变。测试通过 API 把 default 命名空间中的合成 ConfigMap 和 Secret 数据分别写到空的新集群，验证新 UID、旧库摘要不变、回退和再次启动。旧版测试叶证书缺少 AKI，仅历史测试客户端使用兼容验证模式，保留 CA 和主机名验证。新服务器使用独立证书和加密状态。本测试不覆盖整个集群的原地迁移、生产凭据、卷或工作负载转换。

**x86_64 运行时。** 通过 QEMU TCG 启动独立 Linux 内核，禁用外部网卡，测试 mTLS、内置网关、真实容器启动、hostPort 数据响应和删除。使用 Ubuntu noble 的 amd64 Linux 6.8.0-155-generic 和静态 BusyBox。执行 `bash tests/qemu_x86.sh "$VMLINUX" "$BUSYBOX"`，参数分别指向解包的 vmlinuz 和 busybox 文件。脚本从 krun-x86 实例取 curl 和动态库，复用双机构建产物。此场景不覆盖原生物理 x86_64 主机或跨物理机网络。

**长测。** 旧构建和本轮构建分开运行。对本轮构建使用 `K3S_SOAK_NAME=opt-72h bash tests/soak_linux.sh`，指定 K3S_BIN 后执行。进度检查用 `python3 -B tests/check_soak.py build/ga/opt-72h`。本轮服务为 k3s-local-soak-opt-72h，旧服务为 k3s-local-soak。两次运行的时间和结果独立计算。

### 2026-12-15 Pod 与 Deployment 的版本化 watch

原实现每次立即返回全部匹配对象，导致一次 `kubectl wait` 在约 100 毫秒内重复请求数百次。对同一就绪 Deployment 复测，客户端发起 1 次 watch。新实现保留不带版本号和版本 0 的快照行为。使用列表的正数 resourceVersion 时，服务器每 50 毫秒检查一次全局修订号，变化后重新鉴权并以相同筛选条件读取，按库存顺序合并。仅返回本次检测到的变化。同名对象的 UID 改变时，先返回旧对象删除，再返回新对象加入。Deployment 状态变动和全局修订号在同一 SQLite 语句中提交，修订号更新失败会回滚状态。

单次请求最长占用工作协程 2 秒，timeoutSeconds=1 时最多等待约 1 秒。无变化且允许书签时返回 BOOKMARK。未保留历史快照，过期或不匹配的游标返回 410，客户端需要重新列举。列表和 watch 使用全局游标，修改对象的前置条件仍使用 GET 返回的对象版本。该实现可能合并两次采样间的变化，不能保证逐事件重放，已就绪对象上的 kubectl wait 也可能等到轮询结束。

`tests/watch_contracts.py` 检查 TLS 上的新增、更新、删除、选择器、过期游标、超时和真实 kubectl 等待。`tests/watch_load.py` 检查版本写入失败时的回滚，并验证 12 个 TLS 客户端收到同一修订号。Z3 证明的前提是两组输入已按相同规则排序且键唯一，检查单步合并不会越界、不会漏掉同名替换的删除、不会重复报告未变对象且剩余行数严格减少。它没有证明 SQLite 和网络的完整行为。

watch 构建的长测单独使用 `build/ga/watch-72h`。在仓库根目录运行 `python3 -B tests/check_soak.py build/ga/watch-72h` 检查证据。Linux ARM64 虚拟机内的用户服务名为 `k3s-local-soak-watch-72h`。

### 2026-12-15 沙箱回执与节点身份

真实 CRI 在 RunPodSandbox 成功后丢失响应，补查 ListPodSandbox 又失败，原版本重启后一个 Running Pod 对应两个沙箱和一个容器。首次修复在双重响应丢失后保存启动标识，仍有写入前崩溃窗口。当前版本在发送 RunPodSandbox 前原子写入启动标识，写入失败则保留 Scheduled。文件名取自节点 UID 和 Pod UID 的摘要，记录包含启动 UUID 和绑定路径的校验值。重启后仅在完整清单中删除唯一匹配节点名、节点 UID、Pod UID 和启动标识的沙箱。若删除响应丢失，下一次完整清单确认该尝试已消失后才清除记录。损坏记录或多个候选会阻止重建。收到 CreateContainer 成功响应后清除记录。若先发生崩溃，重启时优先恢复已创建的容器，删除 Pod 时清除残余记录。

主机掉电、数据目录丢失或运行时在新清单返回后才完成旧请求仍可能遗留沙箱。校验值用于识别损坏，假设本地数据目录可信且路径不变。SandboxRestart 在 2、3 条记录下分别遍历 21、37 个状态，验证损坏记录不推进、清理前不重建、多候选不删除。模型从记录已保存开始，假设成功的清单完整且同一启动标识不会再新增沙箱，仅验证安全性。

Service 转发、日志和命令执行将节点 UID 传至 CRI 容器及沙箱归属检查。私有网关实测移除节点 UID 后拒绝访问，恢复元数据后代理再次返回原始响应。早期构建的长测使用 `python3 -B tests/check_soak.py build/ga/recovery-72h` 单独检查。返回 2 表示证据尚未收齐。

### 2026-12-15 沙箱创建前的持久化与并发验证

服务端和 agent 在各自数据目录中使用独立的 `.k3s-start.db` 事务锁来协调沙箱创建和删除。获取锁后按 Pod UID 重新查询容器，避免基于旧的批量清单删除已创建容器所在的沙箱。该锁只协调共享同一数据目录的调用方。独立目录、不同宿主机和存储设备断电没有同等保证。原子写入成功与进程被终止的测试不包含磁盘掉电模拟。

`tests/cri_reply_loss.py` 在真实运行时提交 RunPodSandbox 或 CreateContainer 后扣留末帧并终止请求进程。旧版本在前一种情况下无法在 12 秒内恢复带 hostPort 的 Pod。新版本在服务端和独立 agent 上均能恢复同一 Pod UID，审计记录仅有一次启动，删除后容器及沙箱清零。启动锁被占用或锁文件不可用时不创建沙箱，解除阻塞后可重试。SandboxJournal 在 2、3 个竞争者下分别遍历 25、35 个状态，检查写入互斥、沙箱可恢复和已创建容器保留，三个变异均产生反例。

[110 副本对照数据](benchmarks/sandbox-journal-linux-arm64.jsonl)来自两组交替运行，每个版本共 8 次，使用 `tests/cluster_soak.py --replicas 110 --seconds 0`。旧版 e4e9321c 与新版 bc5c0635 的就绪时间中位数分别为 992.5 和 877.5 毫秒，就绪后至清理和数据库检查结束分别为 1.35 和 1.44 秒。每轮零残留。两组均有其他测试并行，结果仅用于观察开销。

`tests/dns_parallel.py` 每轮用 16 个并发客户端发送 8 批混合 TCP 和 UDP 请求，逐条比对事务 ID、问题、8 个 Service 地址或 NXDOMAIN。创建日志版本长测于 2026-12-15 17:58:18 +0800 启动。执行 `python3 -B tests/check_soak.py build/ga/journal-72h --binary build/ga/arm64/k3s/build/journal` 核对可执行文件及进度。旧版长测不能替代当前版本的证据。

三轮集群测试使用循环启动的 nc 监听进程。NodePort 两次返回 502，现有 curl 重试后成功。补充测试对持续监听的客体发起 512 次独立 TCP 连接，每次比对 HTTP 状态和完整回显，Linux 384 次、macOS 128 次均首次通过。两组后端的监听方式不同，暂未确认 502 根因。

### 2026-12-15 服务监听与孤儿沙箱回收

[同一代理上的监听对照](benchmarks/service-listeners-linux-arm64.jsonl)使用 `tests/bench_listeners.py`。每轮先请求 Service API 代理，再通过新 TCP 连接访问 NodePort。每种后端各测单副本和双副本，各 64 对请求。Alpine 的单次 nc 监听循环在两个规模下分别出现 17 和 12 次 NodePort 502。静态客体保持监听套接字打开，两种规模下的 256 个 HTTP 响应均为 200 且正文一致。对照更换了后端实现，无法据此排除所有代理故障。

集群测试保留双副本、Ingress、Service 代理、NodePort 和滚动更新，使用持续监听的测试客体，去掉 NodePort 的 curl 重试。代理专项测试等待客体在 listen 成功后写出的 LISTENING，再连续验证 128 对请求。CRI Running 可能早于应用就绪。此改动没有给生产代理增加重试，也没有引入工作负载就绪探针。若设置了 K3S_GUEST_ELF，需要从当前 tests/guest.c 重新编译。

回收逻辑在取得 CRI 清单后读取本节点所有 Pod UID，包括终态和删除中的对象。SQLite 按 BINARY 排序，读取完成后才对每个沙箱做二分查找。避免为回收加载整个集群的 Pod 详情并逐对比较。绑定、首行或末尾游标失败时测试中两个孤儿沙箱和一个活动容器及其沙箱均保留。下一次成功读取只删除两个孤儿沙箱。Z3 检查二分查找的范围不变量、整数边界和严格进展，假设排序与字节比较一致。

[完整协调耗时](benchmarks/gc-inventory-linux-arm64.jsonl)来自 Linux ARM64 的 `python3 -B tests/bench_gc.py OLD NEW`，使用一个真实运行的 Pod 和 512 条合成的本节点终态记录。两个版本交替各启动四次，每次预热两次后计时十次。40 次请求的中位数由 6.1165 降至 4.537 毫秒，减少 25.8%。同期存在其他测试负载，仅代表该样本。

本版长测于 2026-12-15 18:07:49 +0800 启动。执行 `python3 -B tests/check_soak.py build/ga/gc-72h --binary build/ga/arm64/k3s/build/gc` 核对进度。

### 2026-12-15 本地卷回收

旧版删除使用中的 PVC 会返回 200，并删掉顶层文件、留下嵌套目录。现在只要 Pod 仍引用 PVC，直接删除就返回 409，包括等待清理的 Pod。删除已绑定的 PVC 和写入回收队列在同一 SQLite 事务中完成。控制器核对 UID、路径和引用，清理完成后才确认。命名空间级联删除也进入该队列。绑定路径超过 255 字节时保留 Pending，避免截断路径。

[回归测试](tests/volume_reclaim.py)覆盖入队失败、重启、同名重建、损坏记录、确认失败和符号链接。64 个卷每卷嵌套 16 层，其中一个根目录被临时换成链接。其余 63 个卷正常回收，恢复原目录后队列清空。旧版已遗留且没有队列记录的目录不会自动清理。目录列表以换行符分隔，含换行符的文件名会使该卷保留待重试。测试未覆盖宿主机上其他进程并发替换目录。

Linux ARM64 的 Alpine 用例连续通过 3 次。macOS ARM64 的 v1.37.8 发布包在加载 Alpine 时退出 126，静态客体列举根目录时遗漏挂载点。下文记录 v1.37.9 的修复与复测范围。

<a id="darwin-elf"></a>
#### macOS ARM64 客体执行

Alpine 3.10 的 BusyBox 和 musl 将指令与只读数据放入同一可执行段。原实现将两者一起解码，因数据字碰巧匹配受限指令而拒绝整个映像。修复后，knix 根据 ELF 节范围收窄可执行页面。末页共用代码和数据时，原页保留只读数据，末段代码重定位到单独校验的只读可执行页。缺少可用节表时继续校验整个段。运行时保持写入和执行权限互斥。未向客体声明的部分可选 CPU 指令以未定义指令替代，实际执行会触发 SIGILL。

Linux 程序会使用 Darwin 保留的 x18。当前实现对已识别的整数运算、访存和条件分支保存客体寄存器值。解释器和文件映射的共享库也需要独立处理。支持范围受指令形式、分支距离、每映像 32 KiB 辅助代码空间以及 16 个并发共享库映射记录限制。没有验证任意 glibc 发行版、多线程程序或所有 Linux ABI。macOS 上的完整 Linux 集群套件仍未验证。

托管模式下强制终止 server 后，原 krun 会异步退出。在旧套接字消失之前立即启动另一个 server 可能因独占检查而失败。回归测试等待清理完成后再重启。

根目录枚举合并快照、直接挂载点和可写层，过滤重复项。缓冲区不足时保留下一条目录项。加载器按客体挂载路径解析末级符号链接。测试采用未改动的 ARM64 Alpine 3.10 镜像、静态 musl 客体以及 Ubuntu glibc 2.43。Alpine Shell 连续执行 500 次，最小 glibc 程序连续启动 100 次，共享库完成 25 轮加载、调用和卸载。以上是本机测试。

从 k3s 目录构建后运行以下命令。需 Python 3.12、Zig 和 kubectl v1.32.0。真实 Alpine 测试需设置 K3S_ALPINE_TAR 指向 ARM64 镜像归档。可选的 K3S_GLIBC_LIB 指向包含 ld-linux-aarch64.so.1 和 aarch64-linux-gnu/libc.so.6 的 Linux ARM64 目录。

```sh
export KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix"
export K3S_GUEST_ELF="$PWD/build/volume.elf"
zig cc -target aarch64-linux-musl -static -fPIE -pie -O2 tests/volume_guest.c -o "$K3S_GUEST_ELF"
python3.12 -B tests/darwin_elf.py
python3.12 -B tests/run_cri_e2e.py python3.12 -B tests/volume_reclaim.py --static
python3.12 -B tests/run_cri_e2e.py python3.12 -B tests/volume_reclaim.py
python3.12 -B tests/volume_reclaim.py --managed
python3.12 -B tests/verify_darwin_elf.py
```

Z3 检查分支位移、ADR/ADRP 编码和寄存器字段替换的位向量性质。knix 的 CBMC 检查覆盖现有指令分类等契约。这些结论不构成对整个加载器、汇编切换或共享库语义的证明。

[升级回归](tests/upgrade_roundtrip.py)在旧版建卷，经过升级、降级、再次升级和恢复旧数据库快照，检查 UID、卷内文件和最终回收。数据目录在测试中始终保留，数据库快照不包含卷文件。Linux 与 macOS 均已使用默认 SQLite 通过。原版在 macOS 上无法只读打开已关闭且无辅助文件的 WAL 数据库。保存快照时若只读查询返回 SQLITE_CANTOPEN，新版用禁止创建数据库的辅助连接开启 query_only，让 SQLite 自行建立 WAL 辅助文件。VACUUM INTO 仍由只读连接执行。恢复时不启用辅助连接。在线测试覆盖尚未检查点写回的已提交记录，以及并发事务中的未提交记录。离线测试核对主数据库字节未变，SQLite 可能保留空 WAL 和共享内存文件。

### krun 运行时约束

server 和 agent 仅使用 krun。服务器可以在独立 krun 的套接字暂时无法连接时离线启动，收到不兼容响应时拒绝启动。每条新连接先在 HTTP/2 流 1 调用 Version，核对唯一的名称、运行时版本和 API 版本，再在同一连接的流 3 发送业务请求。检查覆盖 Status、镜像服务、沙箱、容器、日志所需的状态查询和 ExecSync。名称来自端点自报，部署时仍需控制本机套接字访问权限。

[端点回归](tests/krun_only.py)通过本机代理转发真实 krun 请求，分别模拟其他运行时、重复名称、在线切换和恢复，核对不匹配的连接只收到 Version。Pod、Deployment、DaemonSet、Job 和 CronJob 共用模板检查，拒绝非 krun 的 runtimeClassName。节点注册或续约缺少有效的 krun 版本时返回 422。
