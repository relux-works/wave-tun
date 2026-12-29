package cli

import (
	"fmt"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func runtimeLoggingPerformanceWarning(cfg config.ProjectConfig) string {
	if cfg.NetworkMode() != config.RenderModeTun {
		return ""
	}
	level := strings.ToLower(strings.TrimSpace(cfg.LogLevel()))
	switch level {
	case "trace", "debug", "info":
		if maxLines := cfg.LogMaxLines(); maxLines > 0 {
			return fmt.Sprintf("logging.level=%s is verbose for TUN sessions; logging.max_lines=%d bounds the file tail, but sing-box can still spend CPU logging every connection. Set logging.level=\"warn\" for normal runtime use.", level, maxLines)
		}
		return fmt.Sprintf("logging.level=%s is verbose for TUN sessions; sing-box can log every connection and burn CPU/disk. Set logging.level=\"warn\" and logging.max_lines=1000 for normal runtime use.", level)
	default:
		return ""
	}
}

func proxyDNSTransportWarning(cfg config.ProjectConfig, engine string) string {
	resolvedEngine := strings.ToLower(strings.TrimSpace(engine))
	if resolvedEngine == "" {
		resolvedEngine = cfg.EngineType()
	}
	if resolvedEngine == config.EngineAWG || resolvedEngine == config.EngineOpenConnect {
		return ""
	}
	if cfg.NetworkMode() != config.RenderModeTun {
		return ""
	}
	proxy := cfg.ProxyResolver()
	proxyType := strings.ToLower(strings.TrimSpace(proxy.Type))
	if proxyType == "" || proxyType == "tls" {
		return fmt.Sprintf("dns.proxy_resolver uses unpooled DoT (%s:%d); concurrent DNS bursts over tunnel detours can amplify retries and stall resolution. Set dns.proxy_resolver.type=\"https\" (HTTP/2 DoH, port 443, path=\"/dns-query\") and dns.cache_capacity=4096.", proxy.Address, proxy.Port)
	}
	return ""
}
