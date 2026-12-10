# Instalação no Teltonika RUT955 (RutOS)

> **Status:** pacotes compilados com o SDK Teltonika `RUT9_R_GPL_00.07.06.22` (`mips_24kc`). A instalação do `dnp3grep` **ainda não foi testada em um RUT955 físico**. Os pacotes de dependência (`libpcap1`, `libncurses6`, `terminfo`) são os mesmos já usados com `modgrep` e `mqttgrep`, testados no RUT955 com firmware `RUT9_R_00.07.06.22`.

Este guia instala o `dnp3grep` por linha de comando (SSH + `opkg`). O envio de `.ipk` pela WebUI do roteador não funciona (erro "Invalid file").

## Pacotes (baixe na página de Releases)

- `dnp3grep_0.1.0-1_mips_24kc.ipk`
- `libpcap1_1.9.1-3_mips_24kc.ipk`
- `libncurses6_6.2-1_mips_24kc.ipk`
- `terminfo_6.2-1_mips_24kc.ipk`
- `SHA256SUMS`

Compatível com arquitetura `mips_24kc` (RUT950/RUT955). Não instale em roteadores ARM (RUT2xx, RUTX).

## 1. Verifique os arquivos (no computador)

```sh
sha256sum -c SHA256SUMS
```

## 2. Copie para o roteador

```sh
scp -O *.ipk root@192.168.1.1:/tmp/
```

Substitua `192.168.1.1` pelo IP do roteador.

## 3. Verifique o espaço e a arquitetura (no roteador, via SSH)

```sh
ssh root@192.168.1.1
df -h /overlay
opkg print-architecture
```

São necessários cerca de 300 KB livres em `/overlay`. A arquitetura esperada é `mips_24kc`.

## 4. Instale

```sh
opkg install /tmp/libpcap1_1.9.1-3_mips_24kc.ipk /tmp/libncurses6_6.2-1_mips_24kc.ipk /tmp/terminfo_6.2-1_mips_24kc.ipk
opkg install /tmp/dnp3grep_0.1.0-1_mips_24kc.ipk
```

Não é necessário `opkg update`. Pacotes já instalados são ignorados.

## 5. Teste

```sh
dnp3grep -h
dnp3grep -r arquivo.pcap
dnp3grep -i br-lan -p 20000
```

## 6. Remoção

```sh
opkg remove dnp3grep
```

Remova `libncurses6`, `terminfo` e `libpcap1` somente se `modgrep` e `mqttgrep` não estiverem instalados.

## Limitações

Somente DNP3 sobre TCP/IPv4. Não há suporte a UDP, serial ou Secure Authentication.

---

# English summary

Install the `.ipk` files from the Releases page on a Teltonika RUT950/RUT955 (`mips_24kc`, RutOS 7.x) over SSH with `scp -O` and `opkg install`, dependencies first. **Not yet tested on a physical RUT955**; the dependency packages are the same ones used and tested with `modgrep` and `mqttgrep`. The WebUI does not accept `.ipk` uploads.
