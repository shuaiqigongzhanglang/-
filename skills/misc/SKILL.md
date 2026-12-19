---
name: ctf-misc
description: CTF 杂项/取证手法库。图片/音频隐写、流量分析、内存取证、压缩包、日志关联、编码。附件是图片/音频/流量/内存/压缩包时调用。
---

# CTF Misc / 取证

## 何时进入

- 附件是图片/音频/流量(pcap)/内存(raw)/压缩包，或题面要求从日志/镜像还原信息。

## 0. 三十秒定位

```bash
file ./chall                       # 真实类型（改后缀的）
binwalk ./chall                    # 嵌套文件/隐藏数据
strings -a -n 6 ./chall | head
# 图片: zsteg / steghide / exiftool / foremost
# 流量: capinfos / tshark -r x.pcap -Y "http" | head
# 内存: volatility3 -f mem.raw windows.info
# 压缩包: unzip -l / 7z l，先看清单再解；有密码先 zip2john/john
```

## 1. 手法矩阵（现象 → 手法）

| 现象 | 手法 |
|---|---|
| 图片（PNG/JPG/BMP） | `zsteg` LSB、`steghide`、`exiftool` 元数据、`binwalk` 藏文件、宽高爆破（改 IHDR/像素重排） |
| 音频 | `sox`/`audacity` 频谱图、LSB、`mp3stego` |
| 流量 pcap | `tshark` 过滤 http/ftp/dns，导出对象，找 flag/密码/传输文件 |
| 内存 raw | `volatility3`：进程列表、命令行、注册表、文件扫描、密码 |
| 压缩包 | 伪加密、CRC32 爆破（已知内容）、明文攻击、john 爆破密码 |
| 编码/隐写 | base 家族、ROT、二维码、unicode、零宽字符、`binwalk -e` |
| 多源日志/镜像还原攻击链 | 时间戳 + payload 关联多源，还原 IP/webshell/后门/key/flag |

## 2. 模板

```bash
zsteg -a x.png
steghide extract -sf x.jpg -p ""
binwalk -eM x.bin
foremost -i x.img
tshark -r x.pcap -Y "http.request or http.response" -T fields -e http.request.uri
volatility3 -f mem.raw windows.pslist
zip2john x.zip > h; john h --wordlist=/usr/share/wordlists/rockyou.txt
```

## 3. 关键坑（沉淀真实失败）

- **request_id 命名空间各源独立**：多源日志关联不能靠 ID，靠时间戳 + payload 关联。
- **派生密钥要算最终 hex**：不是 SEED，是经派生后的最终密钥。
- **环形读值易错**：OCR/ASCII 读环形序列都读成假的，用字节级解析。
- **改后缀的附件**：先 `file` 看真实类型，别信文件名。
- **binwalk -e 的坑**：解出来的可能是嵌套/损坏，配合 `foremost` 交叉验证。

## 4. 完成定义

- **有 flag**：提交每一步的还原命令 + 关键中间产物 + flag 原文。
- **无 flag**：说明阻塞在「隐写没识出 / 内存版本不匹配 / 密码爆破不出」，给下一步需要的材料。
