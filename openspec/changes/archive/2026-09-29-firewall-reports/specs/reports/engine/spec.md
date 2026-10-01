## Purpose

Coletar e consolidar métricas, incidentes de segurança e estatísticas do firewall por período, renderizar relatórios multi-formato e despachar via SMTP ou sendmail local para destinatários configurados.

## ADDED Requirements

### Requirement: Agregação periódica de métricas e incidentes de segurança
The system SHALL / O sistema DEVE consolidar os dados de atividade do firewall para um intervalo de tempo especificado (`daily`, `weekly`, `monthly`, `semi-annual`, `annual`), agregando bloqueios permanentes e temporários de IP, incidentes detectados pelo LFD (falhas de autenticação SSH/Postfix/Web), varreduras interceptadas pelo módulo portscan, pacotes e bytes descartados por regras nftables e alertas de integridade de processos.

#### Scenario: Agregação com janela de tempo diária
- **WHEN** o agregador compila um relatório para a periodicidade `daily`
- **THEN** o relatório inclui contadores de pacotes/bytes dropados nas últimas 24 horas, o número total de IPs banidos, o ranking dos principais atacantes e a discriminação de violações por serviço do LFD.

#### Scenario: Agregação em janela de tempo estendida (mensal, semestral, anual)
- **WHEN** o agregador compila um relatório para a periodicidade `monthly`, `semi-annual` ou `annual`
- **THEN** o sistema sintetiza métricas consolidadas de longo prazo, tendências de ataque acumuladas e status geral de saúde do firewall sem sobrecarregar o consumo de memória.

### Requirement: Renderização de relatórios multi-formato
The system SHALL / O sistema DEVE prover capacidade de renderizar o relatório em dois formatos complementares: formato HTML estruturado e responsivo para leitura em clientes de e-mail e formato texto com formatação ANSI de alto contraste para exibição em terminais e shells de comando.

#### Scenario: Renderização de e-mail em HTML responsivo
- **WHEN** um relatório é preparado para despacho por correio eletrônico
- **THEN** o sistema gera uma mensagem MIME multipart contendo o corpo em HTML com visual moderno e tabelas organizadas, acompanhado de uma versão fallback em texto puro (`text/plain`).

#### Scenario: Renderização formatada para terminal
- **WHEN** a renderização para terminal é requisitada
- **THEN** o sistema emite uma tabela formatada em caracteres UTF-8 com destaque de cores ANSI (vermelho para ataques/bloqueios, verde para defesas saudáveis e amarelo para alertas) compatível com larguras padrão de terminal.

### Requirement: Despacho de mensagens por SMTP e Sendmail local
The system SHALL / O sistema DEVE suportar envio de relatórios através de conexões de rede SMTP (com suporte a criptografia TLS/STARTTLS e autenticação com credenciais) ou através de invocação de binário sendmail local (`/usr/sbin/sendmail`).

#### Scenario: Envio de relatório via servidor SMTP remoto
- **WHEN** o bloco `[reports.smtp]` está configurado no `fwbull.toml` e o envio periódico é disparado
- **THEN** o sistema conecta ao servidor SMTP via porta segura (465 ou 587 STARTTLS), autentica com usuário/senha e entrega o relatório individualmente ou em cópia oculta para todos os destinatários da periodicidade ativa.

#### Scenario: Envio através de sendmail local
- **WHEN** o método de entrega está configurado como `sendmail`
- **THEN** o sistema alimenta o binário de MTA local com o envelope formatado via entrada padrão (`stdin`) sem depender de conexão de rede externa.

#### Scenario: Tratamento de falhas e tolerância a quedas de conexão
- **WHEN** o servidor SMTP de destino está inacessível ou rejeita a conexão temporariamente
- **THEN** o despachante registra um erro estruturado no log de eventos, não interrompe a operação do daemon principal e não descarta o estado prévio de envio.

### Requirement: Persistência de estado de execuções de relatórios
The system SHALL / O sistema DEVE persistir a data e hora do último envio com sucesso de cada periodicidade em arquivo de estado local (`/var/lib/fwbull/reports_state.json`), impedindo disparos duplicados em caso de reinicialização do serviço ou do sistema operacional.

#### Scenario: Prevenção de reenvio após reinício do host
- **WHEN** um relatório diário é enviado com sucesso e o host é reinicializado logo em seguida
- **THEN** a verificação de estado constata que o envio do dia atual já ocorreu e ignora nova transmissão até a próxima janela configurada.
