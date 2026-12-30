# team-workers Rust NAS 设备端

适用于 Linux x86_64 与 ARM64 的 Docker Compose v2。包内含两种架构的 Rust 可执行文件，BuildKit 自动选择。第一次构建需要拉取固定摘要的 Distroless 基础镜像。无需安装编译器或脚本解释器。

1. 在 Hub 创建设备。在 NAS 上使用独立的非 root 账号，进入解压后的目录，首次配置时执行以下命令。已有配置时请保留原文件。

   ```sh
   umask 077
   mkdir -p config shared
   chmod 700 config
   test -f config/device.json || cp device.example.json config/device.json
   chmod 600 config/device.json
   printf 'TW_UID=%s\nTW_GID=%s\n' "$(id -u)" "$(id -g)" > .env
   ```

2. 在 NAS 本地编辑 `config/device.json`，先核对 Hub 地址，然后填入设备 ID 和密钥。请勿把配置发给他人。使用图形管理器时也可手工设置 TW_UID 和 TW_GID，确保配置目录和文件归该账号所有。
3. 把要提供的文件放入 `shared`，或在 compose.yaml 中将 `./shared` 换成指定共享文件夹的绝对路径。设备只读访问容器内的 `/shared`，命令白名单默认为空。请勿挂载宿主机根目录或 Docker 套接字。
4. 执行 `docker compose up -d --build`，再用 `docker compose logs --tail=20 device` 和 Hub 的设备列表核对上线状态。执行 `docker compose down` 可停止设备。登录配置不会随容器删除。

旧版用户可沿用原有的地址、ID 和密钥。请先停止旧容器，以免同一设备反复重连。旧版的宿主机目录映射与特权设置不会自动迁移。

设备端内置 Python 3.13.18（pip、venv）和 Node.js 24.24.0（npm、npx）。仅在白名单中允许需要的命令。第三方依赖需自行准备。
构建镜像时自动解压运行环境。容器运行时保持非 root 和只读根目录，临时文件可写入 /tmp。容器不含系统 shell，依赖 shell 的 npm 项目脚本需要额外适配。
