# 独立服务器的外置 Secret 密钥

显式指定 `--data-dir` 和 `--secrets-encryption-key-file`。管理员向受信目录预先配置一个独立、随机的 32 字节 KEK，以 64 个十六进制字符存储，允许一个尾随 LF。只接受权限为 0400 或 0600 的普通文件，末级路径不能是符号链接。文件及父目录应由管理员独占，放在数据目录和快照备份范围之外。KEK 需要独立备份。服务读取一次后在进程内使用，运行期间替换文件不会切换 KEK。

```sh
k3s server --data-dir /srv/k3s --secrets-encryption-key-file /run/keys/k3s.hex
k3s secrets-encrypt rotate-keys --data-dir /srv/k3s --secrets-encryption-key-file /run/keys/k3s.hex
k3s etcd-snapshot save --data-dir /srv/k3s --name /backup/k3s.db --secrets-encryption-key-file /run/keys/k3s.hex
```

新库使用随机 DEK 加密 Secret。程序从 KEK 以 HMAC-SHA256 和独立上下文派生封装密钥，使用项目现有的认证加密信封封装主 DEK 和轮转过渡期的备用 DEK。数据库记录密钥 ID 和带有 `k3s:dek:v1:` 前缀的封装密文。缺失或错误的 KEK 无法打开该状态。使用同一密钥文件执行 status、prepare、rotate、reencrypt、rotate-keys 及快照操作。rotate-keys 仅更换 DEK。外置模式拒绝 disable、明文 --enc-key 及 Raft 密钥同步。

## 离线迁移

1. 安排维护窗口。停止旧服务器和所有写入者，完成 SQLite 检查点并正常关闭连接。保留受保护的回退副本。若有 WAL、SHM 或 journal 旁文件，先处理数据库关闭或恢复问题，切勿直接删除旁文件。
2. 在受保护的目录选择不存在的输出文件。迁移需要足够内存容纳整库及验证数据。仅在与源库格式兼容的版本间执行。
3. 迁移命令将旧库复制到内存，使用原密钥读取记录，生成新 DEK 并重新加密，验证记录可读，再通过 SQLite VACUUM INTO 生成新库。不会自动覆盖原库。

```sh
k3s secrets-encrypt migrate --data-dir /srv/k3s --secrets-encryption-key-file /run/keys/k3s.hex --output /srv/k3s/external.db
k3s server --data-dir /srv/k3s --db /srv/k3s/external.db --secrets-encryption-key-file /run/keys/k3s.hex
```

4. 切换后每条维护命令也要指向同一 `--db`。核验业务 Secret 和快照恢复后，按存储介质的密钥销毁与备份保留策略处置旧库、历史快照和其他副本。旧副本仍可包含同库密钥。新库产生写入后直接恢复旧副本会丢失这些写入。

此能力保护独立复制的新版数据库和快照中的 Secret 数据。它不保护已被控制的运行进程、可同时访问 KEK 的主体、历史旧库、主机交换空间或 Secret 在工作负载中的明文副本。当前不支持 Raft 集群外置密钥分发、在线更换 KEK 或 KMS v2。
