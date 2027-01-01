# ioc.rs

用于在本地读取、检查和比较 STM32 工程的 `.ioc` 配置。它提供命令行、stdio JSON-RPC 工具和单独的无外部依赖文本工具。`generate_project` 和 `generate_offline` 是保留的协议名称，**不生成工程**。

## 从源码开始

已验证的工具链是 Rust/Cargo 1.97.1。18 个精确锁定的依赖随源码提供；源码构建不需要厂商工具、设备数据库、登录或网络。

```sh
cargo build --workspace --locked --offline
cargo test --workspace --locked --offline
target/debug/ioc --help
target/debug/ioc cli inspect examples/minimal.ioc
target/debug/ioc diff examples/bench-base.ioc examples/bench-target.ioc
```

`ioc diff` 比较解析后的键和值，而非文本排版。退出码 0 表示相同、1 表示不同、2 表示输入或权限错误。文件必须处于允许根内，重复键会被拒绝。需要保留注释、转义和行尾时，使用 [ioc-text 副本操作](TEXT-OPERATIONS.md)，不要把语义解析器当作任意文件的字节保真编辑器。

## 能力和边界

| 入口 | 功能与约束 |
|---|---|
| `ioc cli inspect`、`validate` | 默认仅静态解析；可报告引脚、外设、时钟投影和已实现的规则。未加载所需数据的检查不是“已通过”，静态结果也不证明硬件正确。 |
| `ioc-db`、`ioc-env` | 读取调用方合法取得的本地器件 XML；CLI 仅在指定 `IOCRS_DB_ROOT` 时装载，索引缓存可写入用户缓存位置。显式指定 `IOCRS_ENV_MANIFEST` 才启用 CLI 启动环境探测。源码不附数据库、固件或真实主机清单。 |
| `plan`、`apply`、`rollback` | 提供计划、备份、收据和回滚。写入须通过启动、允许根和环境等检查；申请计划或登记事务本身可产生文件。默认 apply 不改写配置；受限单标量写入另需 `IOCRS_APPLY_VERIFIED_WRITE=1`、有效计划、预期摘要、人工确认和合格平台锁。不是通用配置编辑器。Linux 上不提供未经验证的跨进程锁回退。 |
| `ioc serve` | 在 stdin/stdout 上传输带 `Content-Length` 帧的 JSON-RPC；诊断写 stderr。可列出八个工具；列出不代表所有操作可用。允许根由 `IOCRS_ALLOWED_ROOTS` 明确指定，默认当前目录。 |
| `inspect --deep`、`validate --tier standard` | 可选的本地 load-only 诊断：需通过环境和平台锁检查；仅在显式指定 `IOCRS_CUBEMX_JAVA`、`IOCRS_CUBEMX_JAR`、`IOCRS_CUBEMX_HOME` 后使用合法安装。仅接受一个受限路径的 `.ioc` 装载命令，不接受任意脚本；路径字符限字母、数字、空格和 `/ : - _ .`。会写临时工程副本，不能代替仿真、完整值域校验或两次生成的收敛验证。 |
| 两个生成工具 | 始终返回 `E_ENV_BACKEND_UNAVAILABLE`、`reason=license_clearance_required`、`available=false`。不会启动生成进程、写生成文件或产生收据。设置 runner、传入本地模板或强制选项也不能启用它们。 |

仅在受信任、稳定的本地目录使用；路径及锁检查不是面对恶意本机进程的操作系统沙箱。本发行版没有附带 ST/IAR IDE 资源、外部模板、参考程序、固件、生成器或第三方示例工程。未进行真正的 Windows 写事务、厂商安装装载、IDE 打开、固件构建或实机验证。

## 核验与来源

```sh
python3 checks/verify_local.py          # Python 3.11+；清洁临时 Cargo home 和构建目录
python3 checks/verify_local.py --java   # 可选：本机 JDK，用公共 API 比较 11 个自拟属性
```

- `ioc-core` 的物理行处理、转义、UTF-16 键序及本项目独立文本工具以公开的 [Java Properties](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/util/Properties.html) 和 [String.compareTo](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/lang/String.html#compareTo(java.lang.String)) 行为为参考，不含 JDK 实现。
- 其他业务代码由项目作者提供。规则表、信封字段、分层诊断、属性模型、投影与事务等接口沿用或适配了已有参考行为。随附的是 Rust 实现，不是原参考程序，也不是从零定义所有兼容协议；当前测试只证明所覆盖的合成行为。新建语义文档的默认注释为 `#ioc.rs properties`；已有文档由具体解析器处理。消息文案不是稳定的机器接口，应以状态码和结构化字段作判断。
- [LICENSE.md](LICENSE.md) 和 [NOTICE.md](NOTICE.md) 仅适用于项目享有权利的部分。第三方源码保持原许可：[清单](THIRD-PARTY.tsv)、[版本、归档地址及摘要](REGISTRY-PROVENANCE.tsv)、各 `vendor/` 子目录的原文和署名。尤其保留 foldhash 0.2.0 的 Zlib 和 unicode-ident 的 Unicode-3.0 并列条件。此项目不代表 ST 或 IAR。

## 可选模板预览

[独立模板预览组件](extras/memory-template-preview/README.md)默认关闭，采用每请求独立内存模板和调用者提供的 JSON。它不是设备工程生成器，不使用任何厂商模板。主工作区仍完全离线且不依赖此组件。该组件另有锁文件，依赖由公共注册表按固定版本提供；可选验证程序会将它复制至隔离临时目录，避免主工作区的 vendor 源配置影响。

```sh
python3 checks/verify_template_preview.py --fetch   # 首次需公共注册表
python3 checks/verify_template_preview.py          # 已具备依赖缓存时完全离线
```

## 依赖维护与 CI

主工作区的依赖更新须同时更新锁文件、vendor 内容、校验清单、第三方许可及来源表，并通过完整的离线核验；仅修改版本号或锁文件的自动更新不应直接合入。模板预览组件使用独立锁文件。公开仓库的 CI 使用标准托管运行器、只读权限和固定版本依赖；不调用私有参考程序、厂商安装、生成器或自托管服务。Windows 托管运行与真实设备/厂商工具验收属于不同范围。
