# Gerador de Certificados do Informatica PowerCenter

Aplicação Windows para gerar, a partir de um PFX, certificados de CA e um `cacerts` existente:

- `infa_keystore.pem`
- `infa_keystore.jks`
- `infa_truststore.pem`
- `infa_truststore.jks`
- cópia atualizada de `cacerts`

O modo “não gerar infa_keystore” permite atualizar somente os dois arquivos `infa_truststore` e a cópia do `cacerts`, sem exigir PFX, senha de PFX, senha de keystore ou OpenSSL.

A janela principal é redimensionável e usa rolagem automática quando o conteúdo não cabe, inclusive em notebooks configurados com escala de exibição superior a 100%. O posicionamento inicial considera a área útil e a escala DPI informadas pelo Windows.

## Requisitos de desenvolvimento

- Windows 11 64 bits
- Python 3.12 ou superior com Tkinter
- OpenSSL
- Java/keytool compatível com o ambiente do PowerCenter

Os usuários da versão empacotada não precisarão instalar Python. A GUI permite escolher explicitamente `openssl.exe` e `keytool.exe`.

## Executar no ambiente de desenvolvimento

```powershell
.\.venv-build\Scripts\Activate.ps1
$env:PYTHONPATH = "$PWD\src"
python -m infa_cert_manager
```

## Executar testes

```powershell
.\.venv-build\Scripts\python.exe -m unittest discover -s tests -v
```

## Compilar a aplicação

O ambiente de build é criado com o Python instalado para todos os usuários:

```powershell
.\scripts\build.ps1
```

O primeiro formato de compilação é `onedir`, gravado em `dist\InfaCertManager`.
Ele facilita diagnóstico e homologação antes da geração da distribuição final em arquivo único.

## Segurança

- Senhas não são gravadas em arquivos de configuração ou logs.
- OpenSSL e keytool recebem senhas por variáveis de ambiente dedicadas, nunca como valores na linha de comando.
- Os resultados são preparados em uma pasta temporária e publicados somente depois de validados.
- Arquivos existentes na pasta de saída não são sobrescritos silenciosamente.
- O `cacerts` original é apenas lido e copiado; nunca é alterado diretamente.
- A limpeza opcional do `infa_keystore.pem`, ativada por padrão, remove atributos auxiliares do OpenSSL e preserva somente os blocos PEM da chave privada e dos certificados.
- A conversão de PKCS12 para JKS não força uma senha individual de chave nas entradas de CA; isso mantém o comportamento do script BAT e permite importar também as `trustedCertEntry`.
- A ajuda e a imagem da janela “Sobre” são incorporadas ao executável e não dependem dos arquivos externos originais.
