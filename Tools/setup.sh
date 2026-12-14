#!/bin/bash
# ============================================================
# setup_pentest.sh — VPS Pentest Setup
# Gray Box: Web App + API REST
# ============================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()  { echo -e "${CYAN}[*]${NC} $1"; }
ok()   { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[-]${NC} $1"; }

TOOLS_DIR="$HOME/tools"
mkdir -p "$TOOLS_DIR"

# ============================================================
# 1. SISTEMA
# ============================================================
log "Atualizando sistema..."
sudo apt-get update -y && sudo apt-get upgrade -y

log "Instalando dependências base..."
sudo apt-get install -y \
    python3 python3-pip python3-dev \
    git curl wget jq \
    ruby-full ruby-dev \
    build-essential libssl-dev libffi-dev \
    libcurl4-openssl-dev libxml2 libxml2-dev libxslt1-dev \
    libldns-dev libgmp-dev zlib1g-dev \
    nmap \
    cargo \
    rename \
    snapd \
    unzip \
    whois \
    dnsutils

ok "Sistema pronto"

# ============================================================
# 2. GOLANG
# ============================================================
log "Instalando Golang..."
GO_VERSION="1.22.3"

# Instala apenas se /usr/local/go não existir
if [ ! -d "/usr/local/go" ]; then
    log "Baixando Go ${GO_VERSION}..."
    wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz
    sudo rm -rf /usr/local/go
    sudo tar -C /usr/local -xzf /tmp/go.tar.gz
    rm /tmp/go.tar.gz
    ok "Go ${GO_VERSION} instalado"
else
    warn "Go já instalado em /usr/local/go, pulando download..."
fi

# Sempre exporta o PATH — independente de já estar instalado
export GOROOT=/usr/local/go
export GOPATH=$HOME/go
export PATH=$GOPATH/bin:$GOROOT/bin:$PATH
mkdir -p "$GOPATH/bin"

# Persiste no .bashrc se ainda não estiver
grep -qxF 'export GOROOT=/usr/local/go' ~/.bashrc    || echo 'export GOROOT=/usr/local/go'             >> ~/.bashrc
grep -qxF 'export GOPATH=$HOME/go' ~/.bashrc          || echo 'export GOPATH=$HOME/go'                  >> ~/.bashrc
grep -qF 'GOPATH/bin:$GOROOT/bin' ~/.bashrc           || echo 'export PATH=$GOPATH/bin:$GOROOT/bin:$PATH' >> ~/.bashrc

ok "Golang $(go version) pronto"

# ============================================================
# 3. FERRAMENTAS GO (método moderno — go install)
# ============================================================
log "Instalando ferramentas Go..."

declare -A GO_TOOLS=(
    # Reconhecimento / URLs
    ["waybackurls"]="github.com/tomnomnom/waybackurls@latest"
    ["gau"]="github.com/lc/gau/v2/cmd/gau@latest"
    ["unfurl"]="github.com/tomnomnom/unfurl@latest"
    ["anew"]="github.com/tomnomnom/anew@latest"
    ["qsreplace"]="github.com/tomnomnom/qsreplace@latest"
    ["assetfinder"]="github.com/tomnomnom/assetfinder@latest"
    ["httprobe"]="github.com/tomnomnom/httprobe@latest"

    # Crawling
    ["katana"]="github.com/projectdiscovery/katana/cmd/katana@latest"
    ["hakrawler"]="github.com/hakluke/hakrawler@latest"
    ["cariddi"]="github.com/edoardottt/cariddi/cmd/cariddi@latest"
    ["gospider"]="github.com/jaeles-project/gospider@latest"

    # Subdomain
    ["subfinder"]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    ["shuffledns"]="github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
    ["chaos"]="github.com/projectdiscovery/chaos-client/cmd/chaos@latest"
    ["amass"]="github.com/owasp-amass/amass/v4/...@master"

    # HTTP / Fingerprint
    ["httpx"]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
    ["naabu"]="github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"

    # Vuln Scanning
    ["nuclei"]="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    ["dalfox"]="github.com/hahwul/dalfox/v2@latest"
    ["kxss"]="github.com/Emoe/kxss@latest"

    # Fuzzing
    ["ffuf"]="github.com/ffuf/ffuf/v2@latest"

    # Utils
    ["gf"]="github.com/tomnomnom/gf@latest"
    ["interactsh-client"]="github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
    ["notify"]="github.com/projectdiscovery/notify/cmd/notify@latest"

    # DNS
    ["dnsx"]="github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    ["alterx"]="github.com/projectdiscovery/alterx/cmd/alterx@latest"

    # Subdomain
    ["github-subdomains"]="github.com/gwen001/github-subdomains@latest"
    ["metabigor"]="github.com/j3ssie/metabigor@latest"
)

for tool in "${!GO_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        warn "$tool já instalado, pulando..."
    else
        log "Instalando $tool..."
        go install "${GO_TOOLS[$tool]}" 2>/dev/null && ok "$tool instalado" || err "Falha ao instalar $tool"
    fi
done

# ============================================================
# 4. PYTHON TOOLS
# ============================================================
log "Instalando ferramentas Python..."

# Helper — sempre usa --break-system-packages no Debian/Ubuntu modernos
pip_install() {
    pip3 install "$@" --break-system-packages 2>/dev/null \
    || pip3 install "$@" --break-system-packages \
    || warn "Falha ao instalar: $*"
}

pip_install_req() {
    pip3 install -r "$1" --break-system-packages 2>/dev/null \
    || pip3 install -r "$1" --break-system-packages \
    || warn "Falha ao instalar requirements: $1"
}

# Arjun — descoberta de parâmetros
pip_install arjun

# Chromium — necessário para Katana no modo JS/headless
log "Instalando Chromium para Katana (JS crawling headless)..."
sudo apt-get install -y chromium 2>/dev/null || sudo apt-get install -y chromium-browser 2>/dev/null || warn "Chromium não instalado — katana headless pode não funcionar"

# Corsy — CORS misconfiguration scanner
if [ ! -d "$TOOLS_DIR/Corsy" ]; then
    git clone https://github.com/s0md3v/Corsy.git "$TOOLS_DIR/Corsy"
    pip_install_req "$TOOLS_DIR/Corsy/requirements.txt"
fi

# JSluice — extração avançada de URLs/secrets em JS (complementa JSScanner)
if ! command -v jsluice &>/dev/null; then
    log "Instalando jsluice..."
    go install github.com/BishopFox/jsluice/cmd/jsluice@latest 2>/dev/null && ok "jsluice instalado" || warn "Falha jsluice"
fi

# Trufflehog — secret scanning em profundidade (git, S3, etc)
if ! command -v trufflehog &>/dev/null; then
    log "Instalando TruffleHog..."
    curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin 2>/dev/null \
    && ok "TruffleHog instalado" || warn "Falha TruffleHog"
fi

# SecretFinder
if [ ! -d "$TOOLS_DIR/SecretFinder" ]; then
    git clone https://github.com/m4ll0k/SecretFinder.git "$TOOLS_DIR/SecretFinder"
    pip_install_req "$TOOLS_DIR/SecretFinder/requirements.txt"
fi

# LinkFinder
if [ ! -d "$TOOLS_DIR/LinkFinder" ]; then
    git clone https://github.com/GerbenJavado/LinkFinder.git "$TOOLS_DIR/LinkFinder"
    pip_install_req "$TOOLS_DIR/LinkFinder/requirements.txt"
    python3 "$TOOLS_DIR/LinkFinder/setup.py" install 2>/dev/null || true
fi

# JSScanner (seu fork)
if [ ! -d "$TOOLS_DIR/JSScanner" ]; then
    git clone https://github.com/rafaelcaria/JSScanner.git "$TOOLS_DIR/JSScanner"
    pip_install_req "$TOOLS_DIR/JSScanner/requirements.txt"
fi

# ParamSpider
if [ ! -d "$TOOLS_DIR/ParamSpider" ]; then
    git clone https://github.com/devanshbatham/ParamSpider.git "$TOOLS_DIR/ParamSpider"
    pip_install_req "$TOOLS_DIR/ParamSpider/requirements.txt"
fi

# Dirsearch
if [ ! -d "$TOOLS_DIR/dirsearch" ]; then
    git clone https://github.com/maurosoria/dirsearch.git "$TOOLS_DIR/dirsearch"
    pip_install_req "$TOOLS_DIR/dirsearch/requirements.txt"
fi

# SQLMap
if [ ! -d "$TOOLS_DIR/sqlmap" ]; then
    git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git "$TOOLS_DIR/sqlmap"
fi

# git-dumper
if [ ! -d "$TOOLS_DIR/git-dumper" ]; then
    git clone https://github.com/arthaud/git-dumper.git "$TOOLS_DIR/git-dumper"
    pip_install_req "$TOOLS_DIR/git-dumper/requirements.txt"
fi

# Sublist3r
if [ ! -d "$TOOLS_DIR/Sublist3r" ]; then
    git clone https://github.com/aboul3la/Sublist3r.git "$TOOLS_DIR/Sublist3r"
    pip_install_req "$TOOLS_DIR/Sublist3r/requirements.txt"
fi

# waymore — evolução do waybackurls com mais fontes (Python)
if ! command -v waymore &>/dev/null; then
    pip_install waymore
fi

# urldedupe — dedup inteligente de URLs (C++, compilado via cmake)
if ! command -v urldedupe &>/dev/null; then
    log "Compilando urldedupe..."
    sudo apt-get install -y cmake 2>/dev/null
    git clone https://github.com/ameenmaali/urldedupe.git "$TOOLS_DIR/urldedupe" 2>/dev/null || true
    cd "$TOOLS_DIR/urldedupe"
    cmake CMakeLists.txt 2>/dev/null && make 2>/dev/null && sudo cp urldedupe /usr/local/bin/
    cd "$TOOLS_DIR"
    ok "urldedupe compilado"
fi

# jwt_tool — testa vulnerabilidades em JWTs
if [ ! -d "$TOOLS_DIR/jwt_tool" ]; then
    git clone https://github.com/ticarpi/jwt_tool.git "$TOOLS_DIR/jwt_tool"
    pip_install_req "$TOOLS_DIR/jwt_tool/requirements.txt"
fi

# 403fuzzer — bypass de endpoints com 403 (4-ZERO-3, shell script)
if [ ! -d "$TOOLS_DIR/403fuzzer" ]; then
    git clone https://github.com/Dheerajmadhukar/4-ZERO-3.git "$TOOLS_DIR/403fuzzer"
    chmod +x "$TOOLS_DIR/403fuzzer/403.sh" 2>/dev/null || true
    ok "403fuzzer instalado"
fi

# clouddetect — detecta CDN/WAF antes de atacar
if [ ! -d "$TOOLS_DIR/clouddetect" ]; then
    git clone https://github.com/initstring/cloud_enum.git "$TOOLS_DIR/clouddetect"
    pip_install_req "$TOOLS_DIR/clouddetect/requirements.txt" || true
fi

# gitleaks — secret scanning em repositórios git expostos
if ! command -v gitleaks &>/dev/null; then
    log "Instalando gitleaks..."
    GITLEAKS_VERSION="8.18.2"
    wget -q "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
        -O /tmp/gitleaks.tar.gz
    tar -xzf /tmp/gitleaks.tar.gz -C /tmp gitleaks
    sudo mv /tmp/gitleaks /usr/local/bin/
    rm /tmp/gitleaks.tar.gz
    ok "gitleaks instalado"
fi

# shodan CLI
if ! command -v shodan &>/dev/null; then
    log "Instalando shodan CLI..."
    pip_install shodan
    ok "shodan CLI instalado"
fi

ok "Ferramentas Python instaladas"

# ============================================================
# 5. FERRAMENTAS RUBY
# ============================================================
log "Instalando WPScan..."
sudo gem install wpscan 2>/dev/null && ok "WPScan instalado" || warn "Falha WPScan"

# ============================================================
# 6. MASSDNS
# ============================================================
if ! command -v massdns &>/dev/null; then
    log "Compilando MassDNS..."
    git clone https://github.com/blechschmidt/massdns.git "$TOOLS_DIR/massdns"
    cd "$TOOLS_DIR/massdns" && make && sudo cp bin/massdns /usr/local/bin/
    cd "$TOOLS_DIR"
    ok "MassDNS instalado"
fi

# ============================================================
# 7. NUCLEI TEMPLATES
# ============================================================
log "Atualizando Nuclei templates..."
nuclei -update-templates -silent 2>/dev/null && ok "Templates atualizados" || warn "Falha ao atualizar templates"

# ============================================================
# 8. GF PATTERNS
# ============================================================
log "Instalando GF patterns..."
mkdir -p ~/.gf
if [ ! -d "$TOOLS_DIR/gf-patterns" ]; then
    git clone https://github.com/1ndianl33t/Gf-Patterns.git "$TOOLS_DIR/gf-patterns"
    cp "$TOOLS_DIR/gf-patterns"/*.json ~/.gf/ 2>/dev/null || true
fi

# ============================================================
# 9. WORDLISTS
# ============================================================
log "Instalando SecLists..."
if [ ! -d "$TOOLS_DIR/SecLists" ]; then
    git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$TOOLS_DIR/SecLists"
    ok "SecLists instalado"
else
    warn "SecLists já existe, pulando..."
fi

# ============================================================
# 10. ALIASES ÚTEIS
# ============================================================
log "Configurando aliases..."

cat >> ~/.bashrc << 'EOF'

# ===== Pentest Aliases =====
alias sqlmap='python3 ~/tools/sqlmap/sqlmap.py'
alias dirsearch='python3 ~/tools/dirsearch/dirsearch.py'
alias sublist3r='python3 ~/tools/Sublist3r/sublist3r.py'
alias secretfinder='python3 ~/tools/SecretFinder/SecretFinder.py'
alias linkfinder='python3 ~/tools/LinkFinder/linkfinder.py'
alias jsscanner='python3 ~/tools/JSScanner/jsscanner.py'
alias paramspider='python3 ~/tools/ParamSpider/paramspider.py'
alias git-dumper='python3 ~/tools/git-dumper/git_dumper.py'
alias corsy='python3 ~/tools/Corsy/corsy.py'
alias jwt_tool='python3 ~/tools/jwt_tool/jwt_tool.py'
alias 403fuzzer='bash ~/tools/403fuzzer/403.sh'
alias clouddetect='python3 ~/tools/clouddetect/cloud_enum.py'
EOF

ok "Aliases configurados"

# ============================================================
# 11. RESUMO FINAL
# ============================================================
echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  INSTALAÇÃO CONCLUÍDA${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  ${CYAN}Ferramentas instaladas em:${NC} $TOOLS_DIR"
echo ""
echo -e "  ${CYAN}Go tools:${NC}"
for tool in waybackurls gau katana hakrawler cariddi subfinder httpx nuclei dalfox ffuf arjun jsluice trufflehog dnsx alterx notify github-subdomains metabigor urldedupe gitleaks shodan waymore; do
    if command -v "$tool" &>/dev/null; then
        echo -e "    ${GREEN}✓${NC} $tool"
    else
        echo -e "    ${RED}✗${NC} $tool"
    fi
done
echo ""
echo -e "  ${YELLOW}Execute: source ~/.bashrc${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
