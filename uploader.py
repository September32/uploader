"""SSH 上传工具入口。

打包命令示例（PyInstaller）：
    pyinstaller --noconfirm --clean --onefile --windowed --name ssh-uploader ^
        --collect-all paramiko uploader.py
"""

from ssh_uploader.ui import main

if __name__ == "__main__":
    main()
