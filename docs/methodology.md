# Metodologia de comparacao

## Fluxo
1. Enumerar hosts da sub-rede (CIDR)
2. Executar ICMP scan paralelo
3. Executar ARP scan com Scapy
4. Usar uniao de hosts para TCP connect scan
5. Executar nmap (`-sn` e `-sT`) para baseline
6. Guardar resultados em JSON para analise

## Metricas sugeridas
- Total de hosts detetados por metodo
- Intersecao entre metodos
- Tempo de execucao por metodo
- Portas abertas por host

## Interpretacao
- `ICMP=true` e `ARP=false` pode indicar host fora do dominio ARP esperado
- `ARP=true` e `ICMP=false` e comum quando ping e bloqueado
- Divergencias com `nmap` podem ocorrer por timeout e ordem de scans

## Cuidados
- ARP exige privilegios elevados
- Limitar concorrencia TCP em redes sensiveis
- Executar apenas em redes autorizadas
