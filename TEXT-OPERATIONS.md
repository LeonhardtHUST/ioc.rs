# 属性比较、约束检查与可逆副本

这些命令仅操作显式输入文件，不读取安装目录、环境数据库，不启动厂商工具，不生成固件或工程。**TARGET 是完整目标属性集合，不是局部补丁**：没有列出的源键会从输出副本删除。先查看 diff。所有输入应是受信任的本地普通文件；新输出不能已经存在，不会覆写原件。

```sh
ioc-text diff examples/bench-base.ioc examples/bench-target.ioc
ioc-text apply-copy examples/bench-base.ioc examples/bench-base.ioc examples/bench-target.ioc edited.ioc
ioc-text check edited.ioc examples/bench.rules
ioc-text revert-copy edited.ioc examples/bench-base.ioc examples/bench-target.ioc restored.ioc
```

- **diff BASE TARGET**：只比较解码的键与值，忽略注释、属性顺序、物理换行和等价转义。每行一个 JSON 对象；null 为缺少，空串是一个值。退出码 0 相同、1 有差异、2 输入错误。重复键拒绝，避免隐藏定义。若需逐字节比较，直接用系统的文件比较工具。
- **check FILE RULES**：RULES 是用户自行编写的 Properties。值仅允许 `present`（存在即可，包括空串）、`eq:完整字面值`、`uint:下限:上限`（闭区间，纯 ASCII 十进制，0 至 18446744073709551615）。不接受空规则集、重复键或未知规则。0 表示这些自定约束都满足；1 表示有不匹配（逐条 JSON）；2 表示检查没有完成。没有器件约束、引脚合法性或电气认证含义。
- **apply-copy CURRENT BASE TARGET NEW**：CURRENT 的原始字节必须等于 BASE。只改不同的源记录，删除键时删去它的整条物理记录；不相关的记录与注释保持原样。新增键按键排序，沿用 BASE 第一行的行尾。只有原文首部非 BOM、删除后会暴露一个作为键字符的 U+FEFF 时，才补一个中性空行以保留其含义。写出前重新解析并验证结果语义。
- **revert-copy CURRENT BASE TARGET NEW**：独立计算预期的已编辑字节，CURRENT 必须与其完全一致。成功后复制 BASE 原字节，包括原键顺序、行尾、注释、转义及 BOM。只拥有目标文件而没有 BASE 并不能恢复原表示。
- CURRENT 是读取时的快照校验，不是对其它进程的文件锁，也不原地修改文件。若底层写入失败，可能留下不完整的新文件；不要把本工具当作系统级原子事务。仅基于这个有界的 UTF-8 Properties 子集，不声称对任意厂商生成文件无损修改。

本次设计只使用独立文本工具及其记录/视图模型，未移植旧事务、兼容投影、设备规则或供应商模板；示例与回归向量是新写的中性数据。公开语法说明见 [Java Properties.load(Reader)](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/util/Properties.html#load(java.io.Reader))；本项目没有复制 JDK 实现，也不承诺模拟该方法的全部容错。
