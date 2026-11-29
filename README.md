# dnp3grep

**dnp3grep** is a fast command-line DNP3 traffic analyzer with an interactive ncurses ladder-diagram interface. It is inspired by [sngrep](https://github.com/irontec/sngrep) and is a sibling of [modgrep](https://github.com/RodolfoCDSantos/modgrep) (Modbus TCP) and [mqttgrep](https://github.com/RodolfoCDSantos/mqttgrep) (MQTT).

## Features

- Analyze DNP3 over TCP from PCAP files or a live network interface (default port 20000)
- Interactive terminal user interface built with ncurses
- Ladder diagram for master/outstation exchanges
- Decodes the data link layer, validates header and data-block CRCs
- Reassembles transport-layer segments into complete application messages
- Decodes the application layer: function code, application sequence, CON/UNS flags and IIN bits
- Shows object headers (group, variation and range or count) of the first objects in each message
- Highlights CRC errors, transport sequence errors and IIN error bits in red
- Request/response latency and raw hexadecimal inspection
- `-d` option to print decoded messages as plain text (PCAP files only)

## Build

### Debian / Ubuntu / Kali Linux

```bash
sudo apt update
sudo apt install -y build-essential cmake git libpcap-dev libncurses-dev
git clone https://github.com/RodolfoCDSantos/dnp3grep.git
cd dnp3grep
cmake -S . -B build
cmake --build build
```

## Usage

### Analyze a PCAP file

```bash
./build/dnp3grep -r capture.pcap
```

### Capture live traffic

```bash
sudo ./build/dnp3grep -i eth0
```

### Use a custom DNP3 port

```bash
./build/dnp3grep -r capture.pcap -p 20001
```

### Apply a BPF filter

```bash
sudo ./build/dnp3grep -i eth0 -f "tcp port 20000"
```

### Print decoded messages as text

```bash
./build/dnp3grep -r capture.pcap -d
```

### Generate a synthetic sample capture

```bash
python3 tools/gen_sample_pcap.py sample.pcap
./build/dnp3grep -r sample.pcap
```

## Interface

The conversation list shows detected master/outstation pairs. Select one and press `Enter` to open the ladder diagram.

- Cyan: message sent by the master
- Yellow: message sent by the outstation
- Red: CRC or transport error, or an IIN error bit (no function code support, unknown object, parameter error)
- `Enter`: show or hide the raw hexadecimal bytes of the first link frame of the message
- `Up/Down` or `j/k`: select a message
- `PgUp/PgDn`: scroll
- `q`: return or exit

## Limitations (v0.1.0)

- TCP over IPv4 only; DNP3 over UDP and serial links are not supported
- TCP segments are assumed to arrive in order; there is no retransmission or out-of-order handling
- Object data (values, quality flags, time stamps) is not decoded; only object headers are shown
- DNP3 Secure Authentication is not decoded
- Validated with synthetic captures only; it has not been tested against real DNP3 devices yet

## License

This project is released under the MIT License.

## Credits

dnp3grep is an independent implementation inspired by [sngrep](https://github.com/irontec/sngrep), developed by Irontec.

---

# dnp3grep (Português brasileiro)

**dnp3grep** é um analisador rápido de tráfego DNP3 para linha de comando, com interface interativa em ncurses e diagrama de escada. É inspirado no [sngrep](https://github.com/irontec/sngrep) e é irmão do [modgrep](https://github.com/RodolfoCDSantos/modgrep) (Modbus TCP) e do [mqttgrep](https://github.com/RodolfoCDSantos/mqttgrep) (MQTT).

## Recursos

- Analisa DNP3 sobre TCP de arquivos PCAP ou de uma interface de rede em tempo real (porta padrão 20000)
- Interface de terminal interativa construída com ncurses
- Diagrama de escada para as trocas entre master e outstation
- Decodifica a camada de enlace e valida os CRCs do cabeçalho e dos blocos de dados
- Remonta segmentos da camada de transporte em mensagens de aplicação completas
- Decodifica a camada de aplicação: código de função, sequência, flags CON/UNS e bits IIN
- Mostra os cabeçalhos de objetos (grupo, variação e faixa ou quantidade) dos primeiros objetos de cada mensagem
- Destaca em vermelho erros de CRC, erros de sequência de transporte e bits de erro do IIN
- Latência entre requisição e resposta e inspeção do conteúdo hexadecimal bruto
- Opção `-d` para imprimir as mensagens decodificadas em texto (somente arquivos PCAP)

## Compilação

### Debian / Ubuntu / Kali Linux

```bash
sudo apt update
sudo apt install -y build-essential cmake git libpcap-dev libncurses-dev
git clone https://github.com/RodolfoCDSantos/dnp3grep.git
cd dnp3grep
cmake -S . -B build
cmake --build build
```

## Uso

### Analisar um arquivo PCAP

```bash
./build/dnp3grep -r captura.pcap
```

### Capturar tráfego em tempo real

```bash
sudo ./build/dnp3grep -i eth0
```

### Usar uma porta DNP3 personalizada

```bash
./build/dnp3grep -r captura.pcap -p 20001
```

### Aplicar um filtro BPF

```bash
sudo ./build/dnp3grep -i eth0 -f "tcp port 20000"
```

### Imprimir as mensagens decodificadas em texto

```bash
./build/dnp3grep -r captura.pcap -d
```

### Gerar uma captura sintética de exemplo

```bash
python3 tools/gen_sample_pcap.py sample.pcap
./build/dnp3grep -r sample.pcap
```

## Interface

A lista de conversas mostra os pares master/outstation detectados. Selecione uma conversa e pressione `Enter` para abrir o diagrama de escada.

- Ciano: mensagem enviada pelo master
- Amarelo: mensagem enviada pelo outstation
- Vermelho: erro de CRC ou de transporte, ou bit de erro do IIN (função não suportada, objeto desconhecido, erro de parâmetro)
- `Enter`: mostra ou oculta os bytes brutos do primeiro quadro de enlace da mensagem
- `Cima/Baixo` ou `j/k`: seleciona uma mensagem
- `PgUp/PgDn`: rola a tela
- `q`: volta ou sai

## Limitações (v0.1.0)

- Somente TCP sobre IPv4; DNP3 sobre UDP e enlaces seriais não são suportados
- Os segmentos TCP são assumidos em ordem; não há tratamento de retransmissão ou de pacotes fora de ordem
- Os dados dos objetos (valores, qualidade, carimbos de tempo) não são decodificados; apenas os cabeçalhos são exibidos
- A autenticação segura do DNP3 (Secure Authentication) não é decodificada
- Validado apenas com capturas sintéticas; ainda não foi testado com dispositivos DNP3 reais

## Licença

Este projeto é distribuído sob a licença MIT.

## Créditos

O dnp3grep é uma implementação independente inspirada no [sngrep](https://github.com/irontec/sngrep), desenvolvido pela Irontec.
