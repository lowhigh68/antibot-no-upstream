-- /etc/antibot/config.local.lua: gia tri rieng cua may, ngoai git.
-- Hop dong: chi ghi de khoa da co + cung kieu; moi bat thuong vao
-- local_override_errors (deploy.sh tu choi reload khi khong rong).
local src = os.getenv("ANTIBOT_SRC") or "./antibot-core/"
if src:sub(-1) ~= "/" then src = src .. "/" end
local pass, fail = 0, 0
local function check(name, ok)
    if ok then pass = pass + 1
    else fail = fail + 1; io.stderr:write("FAIL: ", name, "\n") end
end

local real_getenv = os.getenv
local path = os.tmpname()
local function load_with(content)
    if content then
        local fh = assert(io.open(path, "wb")); fh:write(content); fh:close()
    else
        os.remove(path)
    end
    os.getenv = function(k)
        if k == "ANTIBOT_CONFIG_LOCAL" then return path end
        return real_getenv(k)
    end
    local cfg = assert(loadfile(src .. "core/config.lua"))()
    os.getenv = real_getenv
    return cfg
end

local base = load_with(nil)
check("khong co file: khong loi", #base.local_override_errors == 0)
check("khong co file: khong danh dau nap", base.local_override == nil)
local default_ja3 = base.tls.ja3_cipher

local c = load_with([[return { tls = { ja3_cipher = "probe" },
    unknown_browser_contradiction = { mode = "off" } }]])
check("hop le: khong loi", #c.local_override_errors == 0)
check("hop le: danh dau nap", c.local_override == path)
check("hop le: ghi de ja3", c.tls.ja3_cipher == "probe")
check("hop le: ghi de ubc", c.unknown_browser_contradiction.mode == "off")
check("hop le: khoa anh em giu nguyen", c.thresholds.block == base.thresholds.block)

c = load_with([[return { tlss = { ja3_cipher = "probe" } }]])
check("khoa la cap dau: bao loi", #c.local_override_errors == 1)
check("khoa la cap dau: khong tao khoa", c.tlss == nil)

c = load_with([[return { tls = { ja3_cipher = 1 } }]])
check("sai kieu: bao loi", #c.local_override_errors == 1)
check("sai kieu: giu mac dinh", c.tls.ja3_cipher == default_ja3)

c = load_with([[return { tls = { ja3_cipher = "probe" ]])
check("hong cu phap: bao loi", #c.local_override_errors == 1)
check("hong cu phap: bo ca file", c.tls.ja3_cipher == default_ja3
      and c.local_override == nil)

c = load_with([[return { tls = { ja3_cipher = os.getenv("HOME") } }]])
check("moi truong rong: khong goi duoc ham", #c.local_override_errors == 1
      and c.tls.ja3_cipher == default_ja3)

c = load_with([[return "probe"]])
check("khong tra bang: bao loi", #c.local_override_errors == 1)

os.remove(path)
io.write(string.format("config_local_contract: %d qua, %d hong\n", pass, fail))
os.exit(fail == 0 and 0 or 1)
