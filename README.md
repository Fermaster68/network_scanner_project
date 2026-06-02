# Network Scanner Project (ICMP/ARP/TCP)

Projeto para a disciplina de Gestao e Planeamento de Redes, focado em Raspberry Pi 3.

## Objetivo
Detetar hosts ativos e portas abertas numa sub-rede e comparar resultados entre:
- ICMP ping
- ARP scan (LAN)
- TCP connect scan
- nmap (`-sn` e `-sT`)

## Estrutura
- `src/`: codigo principal
- `configs/`: configuracoes de alvo/portas
- `scripts/`: scripts de execucao
- `results/raw/`: resultados JSON brutos
- `results/processed/`: resultados agregados/comparativos
- `report/`: template para o relatorio
- `docs/`: metodologia e notas tecnicas
- `tests/`: testes unitarios

## Requisitos
- Raspberry Pi OS / Linux
- Python 3.9+
- Permissoes root para ARP com Scapy
- `nmap` instalado para comparacao

## Instalacao
```bash
sudo apt update
sudo apt install -y python3-pip nmap iproute2 net-tools
pip3 install -r requirements.txt
```

## Execucao
```bash
cd /caminho/para/network_scanner_project
sudo python3 src/network_scanner.py --cidr 192.168.1.0/24 --ports 22,80,443
```

Ou com script:
```bash
bash scripts/run_scan.sh 192.168.1.0/24 22,80,443
```

### Execucao agendada com cron
O projeto inclui o script `scripts/cron_scan.sh` para execucao automatica em Linux/Raspberry Pi. Este script foi preparado para:
- correr sempre a partir da raiz correta do projeto
- ler parametros a partir de um ficheiro YAML
- guardar logs em `results/logs/`
- evitar execucoes sobrepostas com `flock`

Editar a configuracao:
```bash
cp configs/targets.example.yaml configs/targets.yaml
nano configs/targets.yaml
```

Exemplo de `configs/targets.yaml`:
```yaml
scan:
  cidr: "auto"   # deteta o IP da maquina e calcula a sub-rede correta
  ports: [22, 80, 443]
  out_dir: "results/raw"
  skip_nmap: true
  debug: false
```

Com `cidr: "auto"`, o cron deteta o IP local da maquina antes de executar o scan e usa a sub-rede desse adaptador. Se for configurada uma sub-rede manual e o IP local nao pertencer a essa rede, o log do cron mostra um aviso.

Dar permissao ao script:
```bash
chmod +x scripts/cron_scan.sh
```

Testar manualmente:
```bash
scripts/cron_scan.sh /caminho/para/network_scanner_project/configs/targets.yaml
```

Adicionar ao cron, por exemplo para executar a cada 30 minutos:
```bash
crontab -e
```

Linhas de exemplo:
```cron
# A cada 30 minutos
*/30 * * * * /caminho/para/network_scanner_project/scripts/cron_scan.sh /caminho/para/network_scanner_project/configs/targets.yaml

# Uma vez por hora
0 * * * * /caminho/para/network_scanner_project/scripts/cron_scan.sh /caminho/para/network_scanner_project/configs/targets.yaml

# Todos os dias as 08:00
0 8 * * * /caminho/para/network_scanner_project/scripts/cron_scan.sh /caminho/para/network_scanner_project/configs/targets.yaml
```

Se estiver a usar ambiente virtual:
```cron
*/30 * * * * PYTHON_BIN=/caminho/para/network_scanner_project/venv/bin/python /caminho/para/network_scanner_project/scripts/cron_scan.sh /caminho/para/network_scanner_project/configs/targets.yaml
```

O script usa `flock` para evitar scans sobrepostos. Logs da execucao agendada ficam em `results/logs/cron_scan_*.log`.

Para verificar os logs:
```bash
ls -lh results/logs/
tail -n 50 results/logs/cron_scan_*.log
```

Nota: para ARP scan com Scapy no Raspberry Pi, o cron deve correr com permissoes adequadas. A opcao simples e usar `sudo crontab -e` para instalar a linha no cron do root.

### Interface gráfica
```bash
cd /caminho/para/network_scanner_project
python3 src/network_scanner_gui.py
```

No Windows:
```powershell
cd C:\projetos\network_scanner_project
python src\network_scanner_gui.py
```

A interface permite:
- escolher o `CIDR` e as portas TCP
- ativar/desativar a comparação com `nmap`
- executar o scan e ver o ficheiro JSON gerado
- carregar resultados existentes de `results/raw/`

### Servidor web (acesso remoto na rede local)
```bash
cd /caminho/para/network_scanner_project
pip install -r requirements.txt
python3 src/network_scanner_server.py
```

No Windows:
```powershell
cd C:\projetos\network_scanner_project
pip install -r requirements.txt
python src\network_scanner_server.py
```

**Acesso local:** http://localhost:5001

**Acesso remoto (Raspberry Pi ou outra máquina na rede):**
- Descobrir o IP da máquina onde está a correr:
  ```bash
  hostname -I  # Linux/Raspberry Pi
  ipconfig     # Windows (procure "IPv4 Address")
  ```
- Aceder em: http://<IP-DA-MAQUINA>:5001

No servidor web, pode:
- Executar scans remotamente
- Visualizar resultados em tempo real
- Carregar resultados anteriores
- Ver logs da execução

## Saida
O scanner grava JSON em `results/raw/` com:
- metodos executados
- hosts por metodo
- portas TCP abertas
- comparacao com nmap
- snapshot de `ip -4 addr` e `ip neigh`

## Nota
Para ARP scan funcionar corretamente, executa com `sudo` no Raspberry Pi.

## Execucao no Windows
```powershell
cd C:\projetos\network_scanner_project
pip install -r requirements.txt
python src\network_scanner.py --cidr 192.168.1.0/24 --ports 22,80,443
```

Sem nmap instalado:
```powershell
python src\network_scanner.py --cidr 192.168.1.0/24 --ports 22,80,443 --skip-nmap
```

Ou com script PowerShell:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_scan.ps1 -Cidr 192.168.1.0/24 -Ports 22,80,443
```

Notas Windows:
- O scanner usa `ping` e `arp -a` no Windows.
- Para comparar com `nmap`, instala nmap e garante que `nmap` esta no PATH.
- ARP pode devolver menos hosts se a cache ARP ainda estiver vazia.
