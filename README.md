# Sistema Hospitalar (AIH/APA)

Sistema em **Python + Flask + HTML/Bootstrap** com controle por perfis:

- **ADM**: acesso total, gestão de usuários, correção de perfil e senha em uma única ação.
- **Médico**: cria AIH e consulta pacientes.
- **Secretaria**: autoriza ou recusa AIH.
- **Anestesista**: registra **Ficha Anestésica (APA unificada)** com campos clínicos completos.
- **Agendamento**: atualiza status (agendado, aguardando agendamento, sem contato, óbito, desistência, outros) e comenta atendimento.

## Como executar

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Acesse `http://localhost:5000`.

Usuário inicial:
- login: `admin`
- senha: `admin123`

## Auditoria e rastreabilidade

- Datas de solicitação/autorização de AIH são travadas no backend e exibidas como readonly.
- Registros possuem timestamp.
- Botão de impressão na AIH e na ficha do paciente.
- Impressão de AIH em PDF com preenchimento sobre modelo (`Modelo AIH.pdf`, configurável por `AIH_TEMPLATE_PDF`).
- Anexos (PDF/imagens/docs) ficam vinculados ao paciente.
- Ficha anestésica/APA inclui dados de medicação, jejum, via aérea, ASA, conduta, planejamento anestésico e recomendações.
- Revisão de sistemas completa (cardiovascular, respiratório, gastrointestinal, neurológico, renal, músculo-esquelético, endócrino, hematológico, hábitos sociais, câncer, obesidade, gravidez).
- Avaliação de via aérea detalhada (história, distâncias, Mallampati, dentes/arcada, pescoço/barba, previsão de via aérea difícil).
- AIH agora exige campos críticos obrigatórios (incluindo CPF, CID 1/2, sinais/sintomas, condições, prova diagnóstica, diagnóstico inicial, especialidade e prioridade).
- APA com validação de preenchimento obrigatório de todos os campos no formulário e no backend.
- Bloco financeiro do agendamento (com anexo e valores) visível para Agendamento/Secretaria/ADM e editável apenas por Agendamento.
- Nova página de fila (visível para Agendamento/Secretaria/ADM) com todos os pacientes ainda não marcados como realizado, ordenada por prioridade médica, oncologia e idade (idosos acima), com ações de realizado/cancelado.
- Em "Pacientes recentes" agora é exibida a especialidade ao lado do nome.
- Ao marcar realizado, exige data da cirurgia e registra prontuário/status/data-hora da ação.
- Registro de fila fica vinculado ao prontuário (status, data da cirurgia e data/hora da ação).
- No dashboard, a especialidade aparece em campo dedicado e há 4 bolinhas de acompanhamento (AIH, Agendamento, APA e Secretaria).
- Cotação financeira permite anexar múltiplos arquivos e calcula/exibe total da conta (Honorários, Diária Enfermaria, Diária UTI, Insumo farmácia e Monitorização) em R$.
- Tela principal e fila de prioridade possuem filtros por nome, data, prontuário, status e critérios de etapa/status.
- Bloco financeiro possui botão de impressão dedicado.
- Filtros no dashboard e na fila incluem especialidade e possuem busca instantânea (enquanto digita).
- AIH: campo "Caráter de internação" padronizado (ELETIVO/URGÊNCIA).
- Fila: pacientes cancelados também saem da lista ativa; ações de realizado/cancelado ficam auditadas no prontuário com usuário, data e hora.
- APA: campos de outras medicações, detalhes e observações são opcionais.
- Secretaria: autorização com anexo, Nº da AIH e data de emissão (travada no formulário), com trilha de auditoria e possibilidade de novo envio no mesmo prontuário.
- Ações de fila (realizado/cancelado) são executáveis somente pelo perfil de Agendamento; há guia própria da Secretaria para AIHs pendentes.
- Novo perfil Diretoria: pode apenas visualizar e usar a guia da diretoria para aprovar/recusar paciente; status da diretoria também entra nas bolinhas do dashboard.
