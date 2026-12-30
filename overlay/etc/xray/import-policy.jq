def geo:
  if startswith("geosite:") then
    "ext:roscom-geosite.dat:" + ltrimstr("geosite:")
  elif startswith("geoip:") then
    "ext:roscom-geoip.dat:" + ltrimstr("geoip:")
  else .
  end;

. as $base |
$sub[0] as $profiles |

if ($profiles | length) != 2 or
   $profiles[0].routing != $profiles[1].routing or
   $profiles[0].dns != $profiles[1].dns
then error("Inconsistent subscription profiles")
else . end |

$profiles[0] as $profile |

if ($profile.routing.rules | type) != "array" or
   ($profile.routing.rules | length) == 0
then error("Missing routing policy")
else . end |

if ($profile.dns.servers | map(.address) | sort) !=
   ["https://77.88.8.8/dns-query","https://8.8.8.8/dns-query"]
then error("Unsupported DNS policy")
else . end |

if ($local | length) != 1 or
   ($local[0].routing.rules | type) != "array" or
   $local[0].routing.rules[-1] != {
     type: "field",
     inboundTag: ["transparent"],
     network: "tcp,udp",
     balancerTag: "failover"
   }
then error("Invalid local policy")
else . end |

.routing.domainStrategy = $local[0].routing.domainStrategy |

.routing.rules = (
  [
    $base.routing.rules[] |
    if ((.inboundTag // []) | index("transparent")) != null then
      .inboundTag |= map(select(. != "transparent")) |
      select(.inboundTag | length > 0)
    else .
    end
  ] +
  [
    $local[0].routing.rules[:-1][] |
    select(.inboundTag == ["transparent"])
  ] +
  [
    $profile.routing.rules[] |
    .inboundTag = ["transparent"] |

    if has("domain") then .domain |= map(geo)
    else . end |

    if has("ip") then .ip |= map(geo)
    else . end |

    if .outboundTag == "proxy" then
      del(.outboundTag) |
      .balancerTag = "failover"
    elif .outboundTag == "direct" then
      . as $rule |
      if any($local[0].routing.rules[]; . == $rule)
      then empty
      else error("Unauthorized direct rule")
      end
    elif .outboundTag == "block" then .
    else error("Unsupported outbound")
    end |

    . as $rule |
    select(all($local[0].routing.rules[]; . != $rule))
  ] +
  [$local[0].routing.rules[-1]]
) |

.dns = $local[0].dns
