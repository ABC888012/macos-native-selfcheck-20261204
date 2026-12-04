package main

import (
    "encoding/base64"
    "encoding/json"
    "strings"

    "uc001vpn/subscription"
)

func require(ok bool, what string) {
    if !ok { panic(what) }
}

func main() {
    line := subscription.Line{ID: 1, Host: "route.example.com", ServerName: "tls.example.com", Port: 443,
        UUID: "11111111-1111-4111-8111-111111111111", PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte,32)),
        ShortID: "1234", UDP: true, Flow: "xtls-rprx-vision"}
    opt := subscription.XrayOptions{TunName:"utun0",ControlHost:"control.example.com",UpstreamAddresses:[]string{"192.0.2.76"},Mode:subscription.ModeSafe}
    raw, err := line.XrayConfig(opt); require(err==nil,"safe profile")
    var cfg struct {
        DNS struct { Hosts map[string][]string `json:"hosts"`; Servers []any `json:"servers"` } `json:"dns"`
        Routing struct { Rules []struct { Domain []string `json:"domain"`; OutboundTag string `json:"outboundTag"` } `json:"rules"` } `json:"routing"`
        Outbounds []struct { Tag string `json:"tag"`; StreamSettings struct { Sockopt map[string]any `json:"sockopt"` } `json:"streamSettings"` } `json:"outbounds"`
    }
    require(json.Unmarshal(raw,&cfg)==nil,"profile JSON")
    require(len(cfg.DNS.Hosts[line.Host])==1 && cfg.DNS.Hosts[line.Host][0]=="192.0.2.76","resolved upstream")
    forced:=false
    for _, out := range cfg.Outbounds { if out.Tag=="selected" && out.StreamSettings.Sockopt["domainStrategy"]=="ForceIP" { forced=true } }
    require(forced,"selected outbound ForceIP")
    domestic:=false
    for _, rule:=range cfg.Routing.Rules { for _, domain:=range rule.Domain { if domain=="geosite:geolocation-cn" && rule.OutboundTag=="direct" { domestic=true } } }
    require(domestic,"safe mode domestic split")
    require(strings.Contains(string(raw),`"port":443`) && strings.Contains(string(raw),`"outboundTag":"reject"`),"UDP 443 reject policy")
    opt.Mode=subscription.ModeGlobal
    global, err:=line.XrayConfig(opt); require(err==nil,"global profile")
    require(!strings.Contains(string(global),`"domain":["geosite:geolocation-cn"],"outboundTag":"direct"`),"global no domestic direct rule")
    opt.UpstreamAddresses=[]string{"not-an-address"}
    _,err=line.XrayConfig(opt);require(err!=nil,"invalid resolved address rejected")
    println("UC001_SOURCE_FUNCTION_PASS resolved-address ForceIP safe/global UDP443 invalid-address")
}
