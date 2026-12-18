---
layout: post
title: "SQLMap CTF Runner：本地 SQL 注入练习工作台"
date: 2026-12-17 00:00:00 +0800
categories: [项目]
---

最近整理了一个用于授权 CTF 题目和本地靶场的工具 **SQLMap CTF Runner**。它提供一个本地网页界面，调用你电脑上安装的 sqlmap，显示运行日志并整理注入信息和 flag 候选。

## 项目文件

- [查看源码与 README]({{ "/projects/ctf-sqlmap-web/README.md" | relative_url }})
- [下载项目 ZIP]({{ "/projects/ctf-sqlmap-web.zip" | relative_url }})
- [使用手册]({{ "/projects/ctf-sqlmap-web/USER_GUIDE.md" | relative_url }})
- [公网目标配置模板]({{ "/projects/ctf-sqlmap-web/local.env.example" | relative_url }})
- [安全说明]({{ "/projects/ctf-sqlmap-web/SECURITY.md" | relative_url }})

## 运行方式

这是需要自行部署的本地工具。使用者需要在自己的电脑安装 Python 和 sqlmap，再按 README 中的步骤启动。默认只监听本机地址 `127.0.0.1`。GitHub Pages 只用于展示文章、文档和下载源码，不会替访问者运行 sqlmap，也不提供在线扫描服务。

请只对 CTF、靶场或明确获得授权的目标使用。不要把本地工作台直接暴露到公网。

## 公网目标配置

默认只允许本机和内网目标。按配置文件方式使用时，请将项目中的 `local.env.example` 复制为项目根目录的 `local.env`，或 Windows 的 `%LOCALAPPDATA%\SQLMapCTFRunner\local.env`，确认其中包含 `ALLOW_PUBLIC_TARGETS=1`。添加后需要停止旧服务并重新启动，才能访问公网网站。页面会显示“公网目标已启用”。

这个开关仅用于你明确获授权的 CTF 或靶场，也可保持关闭并使用 `ALLOWED_HOSTS` 单独配置题目域名。开源仓库只提供模板，请保管好自己的实际配置。

## 许可证

项目按附带的 MIT License 发布，版权署名沿用项目文件中的 `SQLMap CTF Runner contributors`。
