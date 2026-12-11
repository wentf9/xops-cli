import { defineConfig } from 'vitepress'

const repo = 'https://github.com/wentf9/xops-cli'
function sidebar(en = false) {
  const prefix = en ? '/en' : ''
  const item = (zh: string, english: string, path: string) => ({ text: en ? english : zh, link: `${prefix}/${path}` })
  return [
    {
      text: en ? 'Get started' : '开始使用',
      items: [
        item('安装与快速开始', 'Installation and quick start', 'guide/getting-started'),
        item('从旧版升级迁移', 'Upgrading from ≤ v0.16.0', 'guide/migration'),
        item('主机资产、复用模板与配置同步', 'Hosts, profiles, and offline sync', 'guide/hosts'),
        item('AI 集成与安全边界概览', 'AI integration and safety overview', 'guide/agent-skill')
      ]
    },
    {
      text: en ? 'Guides' : '使用指南',
      items: [
        item('SSH、隧道与多路复用', 'SSH, tunnels, and multiplexing', 'guide/ssh'),
        item('命令执行与批量并发', 'Command execution and batch runs', 'guide/exec'),
        item('SFTP 与 SCP 文件传输', 'SFTP and SCP file transfers', 'guide/sftp'),
        item('凭据路由与密钥管理', 'Credential routing and vault', 'guide/credentials'),
        item('离线加密凭据库 (AEAD)', 'Offline encrypted vault (AEAD)', 'guide/offline-store'),
        item('终端工作台 (TUI)', 'Terminal workbench (TUI)', 'guide/tui'),
        item('Playbook、护栏与审计', 'Playbooks, guardrails, and audit', 'guide/automation'),
        item('MCP 服务与 HTTP 流式传输', 'MCP server and HTTP streaming', 'guide/mcp-http'),
        item('MCP 隧道与多路复用工具', 'MCP tunnel and mux tools', 'guide/mcp-tunnels')
      ]
    },
    {
      text: en ? 'Reference and support' : '参考与支持',
      items: [
        item('CLI 命令参考', 'CLI command reference', 'reference/'),
        item('配置参考', 'Config reference', 'reference/config'),
        item('MCP 协议参考', 'MCP protocol reference', 'reference/mcp'),
        item('故障排查', 'Troubleshooting', 'troubleshooting/')
      ]
    }
  ]
}
export default defineConfig({
  title: 'XOps CLI',
  description: 'XOps CLI — 单二进制、零远端依赖的 SSH/SFTP 运维工具与沙箱 MCP 服务端 / Single-binary, agentless SSH/SFTP CLI and sandboxed MCP server',
  base: '/xops-cli/',
  lastUpdated: true,
  buildConcurrency: 2,
  srcExclude: ['development/**', 'en/development/**', 'reference/commands/**', 'en/reference/commands/**'],
  locales: {
    root: {
      label: '简体中文',
      lang: 'zh-CN',
      themeConfig: {
        nav: [
          { text: '快速开始', link: '/guide/getting-started' },
          { text: 'CLI 参考', link: '/reference/' },
          { text: '配置参考', link: '/reference/config' },
          { text: 'MCP 参考', link: '/reference/mcp' }
        ],
        sidebar: sidebar(),
        outline: { label: '本页目录' },
        docFooter: { prev: '上一页', next: '下一页' },
        editLink: { pattern: `${repo}/edit/master/docs/:path`, text: '在 GitHub 上编辑此页' },
        lastUpdated: { text: '最后更新' }
      }
    },
    en: {
      label: 'English',
      lang: 'en',
      description: 'Single-binary, agentless SSH/SFTP CLI and sandboxed MCP server',
      themeConfig: {
        nav: [
          { text: 'Quick Start', link: '/en/guide/getting-started' },
          { text: 'CLI Reference', link: '/en/reference/' },
          { text: 'Config Reference', link: '/en/reference/config' },
          { text: 'MCP Reference', link: '/en/reference/mcp' }
        ],
        sidebar: sidebar(true),
        editLink: { pattern: `${repo}/edit/master/docs/:path`, text: 'Edit this page on GitHub' }
      }
    }
  },
  themeConfig: {
    logo: '/logo.svg',
    socialLinks: [{ icon: 'github', link: repo }],
    search: {
      provider: 'local',
      options: {
        locales: {
          root: {
            translations: {
              button: { buttonText: '搜索文档', buttonAriaLabel: '搜索文档' },
              modal: {
                noResultsText: '未找到结果',
                resetButtonTitle: '清除搜索',
                footer: { selectText: '选择', navigateText: '切换', closeText: '关闭' }
              }
            }
          }
        }
      }
    },
    footer: { message: 'MIT License', copyright: 'XOps CLI contributors' }
  }
})
