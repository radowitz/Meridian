# 公开发布检查表

推送源码、发布容器镜像和创建 GitHub Release 是三个独立操作。每次发布都应明确本次交付范围。

## 1. 公开内容

- [ ] 检查待发布分支相对公开基线的提交列表、文件清单、作者及提交者邮箱。只推送审阅过的提交，避免把其他开发历史带进公开分支。
- [ ] 检查新增内容中的凭据、实际设备地址、个人路径、备份和日志。双栈示例使用文档网段。判断公网地址的单元测试可使用公开 DNS 地址，不向这些地址发送请求。
- [ ] 演示数据文件与截图仅用合成数据。确认生产包不包含演示入口和场景数据。
- [ ] 检查中文和英文 README、用户操作步骤、[更新记录](../CHANGELOG.md)及本地链接。区别当前源码支持的功能和已发布镜像支持的功能。

## 2. 构建与回归

- [ ] 从干净目录运行 [CI 工作流](../.github/workflows/ci.yml) 中的格式、静态分析、Go 测试、前端测试和生产构建。
- [ ] 涉及网络、存储或权限时，补跑对应的[隔离测试及真实环境检查](verification.md)。记录系统、架构和跳过的项目。
- [ ] 核对安装、升级和回滚说明。安装程序、宿主二进制、面板版本、离线组件与恢复镜像应一致。

## 3. 镜像与 Release

- [ ] 确认 [LICENSE](../LICENSE) 和 [第三方声明](../THIRD_PARTY_NOTICES.md) 覆盖本次分发内容，核对镜像仓库、访问范围与工作流权限。
- [ ] 为正式版本准备匹配的 `## vX.Y.Z` 变更记录。未发版的项目保留在 `Unreleased`。
- [ ] 履行第三方许可（[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)「兼容性要点」）：
  - [ ] 把 SmartDNS Release48.4 的源码包作为 Release 附件上传（或在 Release 说明里给出书面源码提供），附 GPL-3.0 全文；
  - [ ] 让镜像带上 wstunnel（BSD-3-Clause）、gost（MIT）、SmartDNS（GPL-3.0）的许可全文和 `THIRD_PARTY_NOTICES.md`（建议放 `/usr/share/meridian/licenses/`，**尚未实现**）；
  - [ ] 如需随包分发地址库，核对 `misakaio/chnroutes2` 数据许可版本和 `mayaxcn/china-ip-list` 引用的 APNIC 数据使用条件。
- [ ] Actions → Release images → Run workflow：先不勾 `publish` 跑一次，确认两种架构都能构建；再勾 `publish` 推送 `ghcr.io/<owner>/meridian:<版本>` 并生成 Release 草稿。
- [ ] 检查 Release 草稿（附件里 SmartDNS 镜像摘要文件等），补发布说明后发布。
- [ ] 只有镜像可用后，才在文档中引用对应版本号、平台与拉取地址。
- [ ] 在一台干净的 Debian 13 上用发布的镜像走一遍快速上手。

## 4. 按版本保留部署证据

每个版本分别核对下列场景的覆盖范围。已有版本的结果不能替代本次验收。

- [ ] `install.sh` 在全新 Debian 13 上的完整运行（含 Docker 安装、镜像拉取 / 构建、`meridian-host`、健康检查）。
- [ ] 管理防火墙 `inet meridian_mgmt` 在真实 Debian 上加载、开机先于 Docker、只放行局域网和 `--allow` 来源、Docker DNAT 的端口也被约束。
- [ ] `upgrade.sh` 的升级与失败自动恢复，`rollback.sh` 的成对回滚和 `pre-rollback` 备份。
- [ ] `release-images.yml` 的一次真实运行（构建、推送、Release 草稿）。
- [ ] 首次配置向导 + 四种模板在真实服务器上部署；直连出口在真实网络上的分流、防泄露、地区组切换和 `/v1/groups/state` 状态读回。
- [ ] 单中继、备用中继组到达的备用枢纽、IX 专线主枢纽在真实网络上的切换。
- [ ] 网络命名空间测试（`MERIDIAN_NETNS_TEST=1`，需要 Linux root）在当前版本上重跑；`docs/evidence/` 里的记录都对应旧版本。
- [ ] 面板下发的二进制在真实主机上的传送、核对和激活；远端预检、补偿、撤回。
- [ ] 真实设备上的泄漏签收（抓包、断隧道、DNS 泄漏测试、手机 IPv6），见 [verification.md](verification.md)。
