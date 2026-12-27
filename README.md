# SSH 上传工具

基于 Python + Tkinter + Paramiko 的 Windows/macOS 桌面 SFTP 上传小工具：支持多服务器配置、密码/私钥登录、文件与文件夹上传、限速、进度与剩余时间显示、暂停/继续与取消上传。文件拖放功能仅支持 Windows。

## 功能

- **服务器配置管理**：多套配置（主机、端口、用户名、密码或私钥、远程目录），支持“测试连接”；配置加密保存在程序目录。远程目录留空时默认使用 `/tmp`，支持 `~` 表示用户主目录及绝对路径。
- **文件/文件夹上传**：可通过按钮选择，也可直接从资源管理器把文件或文件夹拖入窗口（Windows 原生拖放，无需额外依赖）。文件夹保留目录结构（含空目录）；重复的远程路径自动跳过并提示；单文件失败不会中断其余文件。
- **同名文件不覆盖**：目标目录已存在同名文件（或目录）时，上传的文件自动重命名为 `<原名><扩展名>.YYYYMMDDHHMMSS`（例如 `report.pdf.20261225143005`），原文件保持不变；若该时间戳名称也已存在，继续追加 `_2`、`_3`……直到不冲突。
- **断点安全**：每个文件先写入 `<最终目标>.uploading` 临时文件，成功后再替换目标文件。取消或失败时清理临时文件，不会留下半截文件，也不会破坏服务器上已有的同名文件。
- **限速**：按 KB/s 或 MB/s 限速，`0` 或留空表示不限速；等待期间可立即取消。大文件（≥ 8 MB）会拆块并通过多条并行 SSH 连接写入同一临时文件以跑满带宽/限速上限，总速率仍受全局限速约束；服务器需允许一定数量的并发会话，不支持多句柄随机写入时会自动退回单连接。
- **进度反馈**：显示当前文件、总体百分比、已传/总大小、最近约 3 秒的实时速度与预计剩余时间。
- **暂停/继续**：上传过程（包括并行分块上传）可随时暂停并继续，暂停期间冻结进度显示且耗时不计入暂停时间；暂停中可直接取消并清理临时文件。暂停期间若连接被服务器或网络断开，继续时会自动重新连接并从头重传当前文件，已完成的文件不会重传。暂停/继续仅在当前程序会话内有效，不支持关闭程序后的断点续传。
- **主机密钥校验**：默认使用 TOFU（首次连接信任并保存主机密钥到程序目录的 `known_hosts`），之后密钥变化会拒绝连接并提示可能存在中间人攻击。可在配置中关闭“首次信任”，此时只信任系统 `~/.ssh/known_hosts` 和程序目录的 `known_hosts`，未知主机一律拒绝。

## 目录结构

```text
uploader.py                  程序入口（也是 PyInstaller 打包入口）
ssh_uploader/
  config.py                  配置加密读写、原子写入
  core.py                    SSH/SFTP 上传、主机密钥策略、限速、计划展开（不依赖界面）
  dnd.py                     Windows 原生文件/文件夹拖放（WM_DROPFILES）
  resources.py               应用图标定位与窗口图标设置
  ui.py                      Tkinter 界面
assets/                      应用图标（icon.ico / icon.png / icon.svg 及生成脚本）
tests/                       单元测试 + 本地 SFTP 服务端到端测试
```

## 运行

```powershell
pip install -r requirements-dev.txt
python uploader.py
```

首次运行会在程序所在目录生成：

- `config.enc`：加密后的配置。密钥直接写在文件开头固定 32 个字符处（去掉横杠的 UUID），其后为密文
- `known_hosts`：首次信任保存的服务器主机密钥

> 打包后（`sys.frozen`）配置目录为 **exe 所在目录**，升级或重启程序不会丢失配置。

## 测试

```powershell
python -m pytest
```

测试包含配置加密/损坏恢复、上传计划、限速（含多线程共享与空闲不累计额度）、取消与暂停/继续、TOFU 主机密钥策略、错误信息映射、Windows 原生拖放，以及使用 Paramiko 本地 SFTP 服务跑通真实协议的上传、同名重命名、`~` 目录、管道化/并行分块上传、并行暂停继续、暂停断线重连、并行限速与取消。

## 打包

Windows 本地可直接运行根目录下的 `build.bat`：它会安装 `requirements.txt` 中的依赖，并执行与 GitHub Actions 相同的 PyInstaller 打包命令，产物为 `dist\ssh-uploader.exe`。macOS 构建由 GitHub Actions 分别在 Apple Silicon 和 Intel runner 上完成，发布 `ssh-uploader-macos-arm64.dmg` 与 `ssh-uploader-macos-x86_64.dmg`。打开 DMG 后，将 app 拖到“应用程序”文件夹即可安装；Apple Silicon 原生运行 arm64 版本，Intel Mac 使用 x86_64 版本，Apple Silicon 也可通过 Rosetta 运行 x86_64 版本。

macOS 版本目前未进行 Apple Developer ID 签名与公证。首次打开时若被 Gatekeeper 拦截，可在 Finder 中右键点击 app 并选择“打开”。

手动打包命令如下：

```powershell
pyinstaller --noconfirm --clean --onefile --windowed --name ssh-uploader `
  --icon assets/icon.ico --add-data "assets/icon.ico;assets" `
  --collect-all paramiko uploader.py
```

`--icon` 设置 exe 的文件图标，`--add-data` 把图标打进 exe，供主窗口及配置/密钥对话框的标题栏与任务栏使用（源码运行时直接读取 `assets/icon.ico`）。修改图标后可运行 `python assets/build_icon.py` 重新生成 `icon.ico` / `icon.png` / `icon.svg`（需额外安装 `PySide6` 与 `Pillow`）。

GitHub Actions（`.github/workflows/release.yml`）会在推送 `v*` 标签时运行测试、构建 Windows exe 及 macOS arm64/x86_64 DMG，并将所有产物发布到同一个 GitHub Release。

## 已知限制与安全提示

- `config.enc` 将密钥与密文保存在同一个文件（开头固定 32 个字符为去掉横杠的 UUID 密钥）：可防止配置被顺手以明文看到，但无法防御能读取该目录的本机攻击者；对安全要求更高时可改为系统凭据管理器（Windows Credential Manager / keyring）。
- 程序目录中的 `.ssh/`、`config.enc`、`known_hosts` 已加入 `.gitignore`，请勿提交或分享；若之前已生成过私钥并共享过目录，建议重新生成密钥对。
- 上传过程中强制退出程序可能使服务器上残留 `.uploading` 临时文件（不会破坏已有目标文件）。
- 取消上传会强制断开活动连接以立即打断阻塞中的读写/等待，随后尝试用新连接清理 `.uploading` 临时文件；若网络已中断导致清理失败，日志会提示且服务器上可能残留 `.uploading` 文件（不影响已有目标文件）。
- 不支持跨程序重启的断点续传；仅当前会话内的暂停/继续有效，且暂停后继续时若连接已断开会自动重连并重传当前文件（其他连接中断需重新开始上传）。
