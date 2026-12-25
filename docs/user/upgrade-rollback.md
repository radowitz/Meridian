# 升级与回滚

首次安装见 [quickstart.md](quickstart.md) 和 [install.md](install.md)。升级和回滚只换面板镜像、宿主 `meridian` 二进制和数据卷，不动正在运行的数据面。

## 升级当前源码

在已更新的源码根目录执行。使用独立镜像名，避免覆盖正在运行的镜像标签。网关与构建机架构不同时，在构建命令中指定网关平台，例如 `--platform linux/arm64`。

```sh
image="meridian:local-$(git rev-parse --short HEAD)"
sudo docker build -f deploy/Dockerfile -t "$image" .
archive=$(mktemp)
sudo docker save -o "$archive" "$image"
sudo bash deploy/debian/upgrade.sh --image-tar "$archive"
```

网关离线时可在另一台机器构建并转移镜像包。运行依赖与离线组件版本均未变化时，也可参考[离线构建和镜像清理](../install-debian13.md#离线更新与镜像占用)。

## 核对数据面

1. 在「部署」查看网关差异并预检。核对管理通道、规则和隧道，处理阻断项后按面板顺序安装。新版协议计数器和多中继控制器需要相应的网关规则与脚本。
2. 核对 `meridian-host`、`meridian-failover` 和已启用的嗅探、日志服务。若只重载了配置，旧进程可能仍在运行。下面的检查显示当前进程使用的程序文件。若显示 `(deleted)`，应在维护窗口重启相应服务，嗅探重启会断开在途连接。
3. 核对待部署数量、WSS 监听器指纹、国内外出口、流量窗口和日志新增记录。升级前没有采集的 IPv4、IPv6 占比不能补算。详见[验收清单](../verification.md)。

```sh
pid=$(systemctl show -p MainPID --value meridian-sniff.service)
if [ "$pid" -gt 0 ]; then sudo readlink "/proc/$pid/exe"; fi
```

### 升级后启用广告拦截面板

启用了 TCP 嗅探的网关，请先确认宿主程序已经更新。如果上面的检查发现嗅探服务仍使用旧程序，在维护窗口执行以下命令。现有嗅探连接会断开，客户端需要重连。

```sh
sudo systemctl restart meridian-sniff.service
sudo systemctl is-active meridian-host.service meridian-sniff.service
```

打开「名单 → 广告拦截」，核对已有订阅的 PCDN 设置、统计和生效状态。升级不会自动为旧订阅关闭 PCDN 拦截。若旧订阅保留了失败或未确认的状态，可手动更新重试。旧版首次下载中断且生效状态为空时，若内容未变，手动更新可能不会触发重载。请核对部署状态，等待下一次内容变更或完整安装后再确认。详见[广告拦截指南](adblock.md)。

## 使用已发布的镜像或镜像包

按需要选择下面一种方式。使用环境变量时先设置实际版本号或镜像名。

```sh
sudo bash deploy/debian/upgrade.sh "$VERSION"           # 已发布的版本号
sudo bash deploy/debian/upgrade.sh --image "$IMAGE"
sudo bash deploy/debian/upgrade.sh --image-tar meridian.tar.gz
#   --keep N              保留最近 N 份备份（默认 5）
#   --health-timeout S    健康检查等待秒数（默认 90）
```

过程：

1. 记录正在运行的镜像（ID 与名称）；`deploy/.env` 缺少 `MERIDIAN_BIND` 时从现有容器补上，地址不变。
2. 拉取或载入新镜像，核对架构。拉取失败时什么都不改。新旧镜像相同则直接结束。
3. 停止面板容器（停止写入），把数据卷和凭据卷、`deploy/.env`、宿主 `meridian` 二进制备份到 `/var/lib/meridian-backups/<编号>/`（目录 0700，带 `SHA256SUMS`），旧镜像打上 `meridian-rollback:<编号>` 标签以免被清理。
4. 换上新的宿主二进制并重启 `meridian-host`，用新镜像重建面板容器。
5. 检查容器运行且 `/api/health` 应答。**失败即自动恢复**：卷、`.env`、二进制和旧镜像一起回到第 3 步的状态，退出码 1。
6. 成功后只保留最近 N 份备份。

数据面（`meridian.service`）在整个过程中不停。unit 文件、sysctl 和管理防火墙归 `install.sh` 管，`upgrade.sh` 不安装也不改它们。

**旧安装如果缺少管理防火墙，需要重跑一次 `install.sh`。** 管理防火墙（`inet meridian_mgmt`，局域网网卡和来源网段同时匹配，见 [install.md](install.md#管理防火墙)）只由 `install.sh` 安装。已有部署只跑 `upgrade.sh` 得不到它。确认缺少该表后在网关上执行一次：

```sh
sudo bash deploy/debian/install.sh        # 沿用 deploy/.env 里的镜像和地址；不重新生成任何凭据
sudo nft list table inet meridian_mgmt    # 确认已加载
```

以后某个版本的说明再要求时，同样重跑一次。

`install.sh`、`upgrade.sh`、`rollback.sh` 共用一把锁（`/run/meridian-upgrade.lock`），同一时间只能运行一个；本机没有 `flock`（util-linux）时三个脚本都拒绝运行。

备份里有全部服务器的 SSH 凭据和私钥，按私钥对待。

## 回滚

**降级到不支持广告例外格式的版本前，先恢复兼容的网关配置。** 旧程序无法识别仅匹配指定后缀条目的排除项和带截止时间的例外。请在新版面板撤销这些放行并开启 PCDN 拦截，等待安装完成，或恢复已核实兼容的网关快照。只有确认 `/etc/meridian/rules/order.conf` 和 `decide.json` 已恢复旧格式后，才恢复旧程序。若已完成这一步，无需重复回滚网关。

其他需要回滚数据面的升级，请先核对上一份网关快照，在面板执行运行时回滚并验证路由和解析。再按需使用下面的脚本恢复配套面板和宿主程序。脚本不会替你撤回已下发到远端的配置。

```sh
sudo bash deploy/debian/rollback.sh --list             # 列出备份
sudo bash deploy/debian/rollback.sh                    # 回到最新一份备份（会确认）
sudo bash deploy/debian/rollback.sh 20261118T010203Z --yes
```

回滚把一份备份**成对**恢复：备份时的卷内容加上写下这些数据的镜像。备份之后在面板里做的修改会丢失，所以回滚前先把当前状态另存为一份 `pre-rollback` 备份，回滚本身也能撤回。以下情况拒绝回滚：

- 备份文件与 `SHA256SUMS` 不符；
- 本机已经没有 `meridian-rollback:<编号>` 镜像，或架构不符。

恢复卷分两步：先把两个卷的备份都解包到各自卷里的临时目录，两份都成功后再整体替换。任一份解包失败，两个卷都保持原样。恢复后要求 `meridian-host` 重启成功并建立控制套接字；连 `systemctl list-unit-files meridian-host.service` 都失败时，按恢复失败处理，不报成功。

不支持把旧镜像直接跑在新数据上（任意降级）。

## 在网关上调用 API

```sh
sudo bash deploy/debian/api.sh GET /api/meta
sudo bash deploy/debian/api.sh POST /api/validate < topology.json
```

面板口令在容器内读取，不会打印、不复制到宿主，也不出现在任何进程的命令行里（宿主的 `docker exec` 和容器里的 `curl` 都没有）：容器内的 shell 用内建命令把 `Authorization` 首部写进一个新建的 0600 临时 curl 配置文件，`curl -K` 从文件读取，调用结束即删除。路径必须以 `/api/` 开头，不能含 `.` 或 `..` 段（包括 `%2e` 编码形式和编码的斜杠）。

## 本地验证

脚本的参数、重复执行和失败恢复由 `internal/deployscripts` 的离线测试覆盖（用桩代替 docker/systemctl/curl，不连真实 Docker）。这只是代码回归，不等于在真实网关上的验证。
