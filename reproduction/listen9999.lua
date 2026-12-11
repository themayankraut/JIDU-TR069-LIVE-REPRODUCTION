-- listen9999.lua - CWMP transfer listener for the arm leg.
-- The Download response in the delivery session points the agent at
-- http://<device>:9999/f.img; the in-session TCP connect fires
-- xfrConnected() which sets eDownload_status (the kill-switch arm).
-- Stage on the device and run:  ( lua /tmp/listen9999.lua >/tmp/l.out 2>&1 & )
local nixio = require("nixio")
local s = nixio.socket("inet", "stream")
s:setopt("socket", "reuseaddr", 1)
s:bind("0.0.0.0", 9999)
s:listen(16)
local f = io.open("/tmp/listen9999.log", "a")
while true do
  local c = s:accept()
  if c then
    local hdr = ""
    while true do
      local d = c:recv(256)
      if not d or #d == 0 then break end
      hdr = hdr .. d
      if #hdr > 2048 then break end
    end
    f:write(os.date("%H:%M:%S ") .. (hdr:match("^(%S* %S* [^\r\n]*)") or "?") .. "\n")
    f:close(); f = io.open("/tmp/listen9999.log", "a")
    c:send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDATA")
    c:close()
  end
end
