import json
import os
import sqlite3
from io import BytesIO
from datetime import date, datetime
from zoneinfo import ZoneInfo
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "hospital.db"
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ROLES = {
    "adm": "Administrador",
    "medico": "Médico",
    "anestesista": "Anestesista",
    "agendamento": "Agendamento",
    "secretaria": "Secretaria",
    "diretoria": "Diretoria",
    "autorizador": "Autorizador",
}

STATUS_OPTIONS = [
    "agendado",
    "aguardando agendamento",
    "sem contato",
    "óbito",
    "desistência",
    "outros",
]

SPECIALTY_OPTIONS = [
    "C. GERAL",
    "GINECOLOGIA",
    "OFTALMOLOGIA",
    "ONCOLOGIA",
    "ORTOPEDIA",
    "OTORRINO",
    "PLASTICA",
    "PEDIATRIA",
    "UROLOGIA",
    "VASCULAR",
    "ODONTO",
    "NEUROCIRURGIA",
]

MEDICATION_OPTIONS = [
    "metformina",
    "forxiga",
    "gliclazida",
    "insulina_nph",
    "insulina_reg",
    "levotiroxina",
    "losartana",
    "hctz",
    "atenolol",
    "propanolol",
    "anlodipino",
    "carvedilol",
    "sinvastatina",
    "doxazosina",
    "tansulozina",
    "aas",
    "clopidogrel",
    "clonazepam",
]

PLANEJAMENTO_OPTIONS = [
    "local",
    "sedacao",
    "raquianestesia",
    "peridural",
    "geral",
    "bloqueio",
    "a_definir",
]


REVISAO_SISTEMAS_OPCOES = {
    "cardiovascular": ["normal", "hipertensao_arterial", "angina_coronariopatia", "infarto_agudo_miocardio", "insuficiencia_cardiaca", "doenca_valvular", "arritmia", "doenca_vascular_periferica", "tolerancia_exercicio_maior_4_mets", "tolerancia_exercicio_menor_4_mets", "outros"],
    "respiratorio": ["normal", "tabagista", "dpoc", "asma", "apneia_sono", "ivas_recente", "dependencia_o2", "outros"],
    "gastrointestinal": ["normal", "refluxo_gastro_esofagico", "hernia_hiato", "gastrite", "doenca_hepatica", "obstrucao_intestinal", "hepatite", "outros"],
    "neurologico": ["normal", "convulsoes", "avc_ait", "paralisia_cerebral", "lesao_medular", "aneurisma", "cefaleia_cronica", "outros"],
    "renal": ["normal", "doenca_renal", "insuficiencia_renal", "dialise", "outros"],
    "musculo_esqueletico": ["normal", "artrite", "dor_lombar", "doenca_neuromuscular", "outros"],
    "endocrino": ["normal", "diabetes", "hipertireoidismo", "hipotireoidismo", "outros"],
    "hematologico": ["normal", "doenca_hematologica", "tendencia_sangramento", "anemia", "outros"],
    "habitos_sociais": ["normal", "tabagismo", "etilismo", "drogas_ilicitas", "ex_tabagista"],
    "cancer": ["normal", "quimioterapia", "radioterapia", "outros"],
    "obesidade": ["nao", "sim", "grau_i", "grau_ii", "grau_iii"],
    "gravidez": ["negativo", "positivo"],
}

VIA_AEREA_OPCOES = {
    "historia_via_aerea_dificil": ["sim", "nao"],
    "distancia_interincisivos": [">3cm", "<3cm"],
    "protrusao_mandibula": ["normal", "limitada"],
    "palato_arquedo": ["sim", "nao"],
    "distancia_tireomentoniana": [">5cm", "<5cm"],
    "mallampati": ["I", "II", "III", "IV"],
    "extensao_cervical": ["normal", "limitada"],
    "circunferencia_cervical": ["normal", "aumentada"],
    "dentes": ["conservados", "ausentes", "protese_sup_inf"],
    "arcada_dentaria": ["longos", "superior_protrusa"],
    "pescoco": ["normal", "curto", "grosso"],
    "presenca_barba": ["sim", "nao"],
    "complacencia_submandibular": ["normal", "diminuida"],
    "distancia_esternomentoniana": [">12.5cm", "<12.5cm"],
    "previsao_via_aerea_dificil": ["sim", "nao"],
}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
app.config["AIH_TEMPLATE_PDF"] = os.environ.get("AIH_TEMPLATE_PDF", str(BASE_DIR / "Modelo AIH.pdf"))


def desenhar_campos(pdf_canvas, valor, x_inicial, y, espacamento=15):
    if not valor:
        return
    valor = "".join(filter(str.isdigit, str(valor)))
    for i, char in enumerate(valor):
        pdf_canvas.drawString(x_inicial + (i * espacamento), y, char)


def desenhar_campos_cep(pdf_canvas, valor, x_inicial, y, espacamento=12):
    if not valor:
        return
    valor = "".join(filter(str.isdigit, str(valor)))
    for i, char in enumerate(valor):
        pdf_canvas.drawString(x_inicial + (i * espacamento), y, char)


def formatar_data(data_iso):
    if not data_iso:
        return ""
    try:
        return datetime.strptime(str(data_iso), "%Y-%m-%d").strftime("%d/%m/%Y")
    except ValueError:
        try:
            return datetime.fromisoformat(str(data_iso)).strftime("%d/%m/%Y %H:%M:%S")
        except ValueError:
            return str(data_iso)


def marcar_opcao(pdf_canvas, valor, esperado, x, y):
    if (valor or "").upper() == esperado:
        pdf_canvas.drawString(x, y, "X")


def draw_text_wrapped(pdf_canvas, texto, x, y, largura_max, altura_linha=12, fonte="Helvetica", tamanho=8):
    from reportlab.pdfbase.pdfmetrics import stringWidth

    if not texto:
        return

    pdf_canvas.setFont(fonte, tamanho)
    palavras = str(texto).split(" ")
    linha_atual = ""
    y_atual = y

    for palavra in palavras:
        teste_linha = linha_atual + palavra + " "
        largura = stringWidth(teste_linha, fonte, tamanho)
        if largura <= largura_max:
            linha_atual = teste_linha
        else:
            pdf_canvas.drawString(x, y_atual, linha_atual)
            y_atual -= altura_linha
            linha_atual = palavra + " "

    if linha_atual:
        pdf_canvas.drawString(x, y_atual, linha_atual)


def gerar_pdf_aih(dados):
    from pypdf import PdfReader, PdfWriter
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas

    modelo = Path(app.config["AIH_TEMPLATE_PDF"])
    if not modelo.exists():
        raise FileNotFoundError(f"Modelo de AIH não encontrado: {modelo}")

    reader = PdfReader(str(modelo))
    writer = PdfWriter()

    overlay_buffer = BytesIO()
    pdf_canvas = canvas.Canvas(overlay_buffer, pagesize=A4)
    pdf_canvas.setFont("Helvetica", 9)

    pdf_canvas.drawString(35, 745, "IRMANDADE DA SANTA CASA DE MISERICÓRDIA DE PORTO FELIZ")
    pdf_canvas.drawString(474, 745, "2  0   7   9   9  2  5")
    pdf_canvas.drawString(35, 720, "IRMANDADE DA SANTA CASA DE MISERICÓRDIA DE PORTO FELIZ")
    pdf_canvas.drawString(474, 720, "2  0   7   9   9  2  5")

    pdf_canvas.drawString(35, 678, dados.get("nome_paciente") or "")
    pdf_canvas.drawString(468, 680, dados.get("prontuario") or "")
    desenhar_campos(pdf_canvas, dados.get("cns"), 42, 655, 17)
    pdf_canvas.drawString(322, 655, formatar_data(dados.get("data_nascimento")))
    marcar_opcao(pdf_canvas, dados.get("sexo"), "M", 420, 655)
    marcar_opcao(pdf_canvas, dados.get("sexo"), "F", 470, 655)
    pdf_canvas.drawString(35, 632, dados.get("nome_mae") or "")
    desenhar_campos(pdf_canvas, dados.get("telefone1"), 417, 632)
    desenhar_campos(pdf_canvas, dados.get("telefone2"), 417, 608)
    pdf_canvas.drawString(35, 609, dados.get("responsavel") or "")
    pdf_canvas.drawString(35, 590, dados.get("endereco") or "")
    pdf_canvas.drawString(35, 565, dados.get("municipio") or "")
    pdf_canvas.drawString(510, 655, dados.get("raca_cor") or "")
    pdf_canvas.drawString(370, 565, dados.get("ibge") or "")
    pdf_canvas.drawString(450, 565, dados.get("uf") or "")
    desenhar_campos_cep(pdf_canvas, dados.get("cep"), 482, 565)

    draw_text_wrapped(pdf_canvas, dados.get("sinais"), 35, 530, 520, 11, "Helvetica", 10)
    draw_text_wrapped(pdf_canvas, dados.get("condicoes"), 35, 420, 520, 11, "Helvetica", 10)
    draw_text_wrapped(pdf_canvas, dados.get("provas"), 35, 365, 520, 11, "Helvetica", 10)
    pdf_canvas.drawString(275, 315, dados.get("cid_principal") or "")
    pdf_canvas.drawString(380, 315, dados.get("cid_secundario") or "")
    pdf_canvas.drawString(480, 315, dados.get("cid_associado") or "")

    pdf_canvas.drawString(35, 250, dados.get("clinica") or "")
    pdf_canvas.drawString(135, 250, dados.get("carater") or "")
    pdf_canvas.drawString(35, 315, dados.get("diagnostico") or "")
    pdf_canvas.drawString(35, 275, dados.get("descricao_procedimento") or "")
    pdf_canvas.drawString(405, 275, dados.get("codigo_procedimento") or "")
    pdf_canvas.drawString(290, 228, formatar_data(dados.get("data_solicitacao")))
    pdf_canvas.drawString(30, 40, formatar_data(dados.get("data_autorizacao")))
    pdf_canvas.drawString(35, 228, dados.get("nome_prof") or "")
    desenhar_campos(pdf_canvas, dados.get("numero_doc_prof"), 340, 250)
    pdf_canvas.drawString(300, 250, dados.get("doc_prof") or "")

    desenhar_campos(pdf_canvas, dados.get("cnpj_seguradora"), 182, 190)
    desenhar_campos(pdf_canvas, dados.get("cnpj_empresa"), 182, 165)
    pdf_canvas.drawString(425, 190, dados.get("numero_bilhete") or "")
    pdf_canvas.drawString(425, 165, dados.get("cnae") or "")
    pdf_canvas.drawString(515, 165, dados.get("cbor") or "")
    pdf_canvas.drawString(515, 190, dados.get("serie") or "")

    pdf_canvas.drawString(400, 90, dados.get("numero_autorizacao") or "")
    pdf_canvas.drawString(35, 100, "MARIA IZABEL DA SILVA")
    pdf_canvas.drawString(300, 100, dados.get("orgao_emissor") or "")
    desenhar_campos(pdf_canvas, dados.get("numero_doc_autorizador"), 157, 75)
    pdf_canvas.drawString(157, 75, "7 0 8 7 0 3 1 0 9 8 8 2 5 9 4")
    pdf_canvas.drawString(35, 75, dados.get("doc_autorizador") or "")
    pdf_canvas.drawString(107, 78, "x")

    assinatura_stored_name = (dados.get("assinatura_stored_name") or "").strip()
    if assinatura_stored_name:
        assinatura_path = UPLOAD_DIR / assinatura_stored_name
        if assinatura_path.exists():
            pdf_canvas.drawImage(ImageReader(str(assinatura_path)), 358, 210, width=200, height=45, mask="auto")

    autorizador_assinatura = (dados.get("autorizador_assinatura_stored_name") or "").strip()
    if autorizador_assinatura:
        autorizador_path = UPLOAD_DIR / autorizador_assinatura
        if autorizador_path.exists():
            pdf_canvas.drawImage(ImageReader(str(autorizador_path)), 150, 24, width=200, height=45, mask="auto")

    pdf_canvas.save()
    overlay_buffer.seek(0)
    overlay = PdfReader(overlay_buffer)

    page = reader.pages[0]
    page.merge_page(overlay.pages[0])
    writer.add_page(page)

    output_buffer = BytesIO()
    writer.write(output_buffer)
    output_buffer.seek(0)
    return output_buffer


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def iso_now():
    return datetime.now(ZoneInfo("America/Sao_Paulo")).replace(microsecond=0).isoformat()

def log_audit(action, entity, entity_id, old_data=None, new_data=None, patient_id=None):
    user = current_user()
    if not user:
        return
    get_db().execute(
        """
        INSERT INTO audit_logs (action, entity, entity_id, patient_id, old_data, new_data, changed_by, changed_at)
        VALUES (?,?,?,?,?,?,?,?)
        """,
        (
            action,
            entity,
            str(entity_id) if entity_id is not None else None,
            patient_id,
            json.dumps(old_data, ensure_ascii=False) if old_data is not None else None,
            json.dumps(new_data, ensure_ascii=False) if new_data is not None else None,
            user["id"],
            iso_now(),
        ),
    )

def parse_brl_value(value):
    if value is None:
        return 0.0
    txt = str(value).strip().replace("R$", "").replace(" ", "")
    if "," in txt and "." in txt:
        txt = txt.replace(".", "").replace(",", ".")
    elif "," in txt:
        txt = txt.replace(",", ".")
    try:
        return float(txt)
    except ValueError:
        return 0.0


def format_brl_value(value):
    amount = parse_brl_value(value)
    s = f"{amount:,.2f}"
    s = s.replace(",", "X").replace(".", ",").replace("X", ".")
    return f"R$ {s}"


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome_paciente TEXT NOT NULL,
            prontuario TEXT,
            cpf TEXT,
            cns TEXT,
            data_nascimento TEXT,
            sexo TEXT,
            raca_cor TEXT,
            etnia TEXT,
            telefone1 TEXT,
            telefone2 TEXT,
            nome_mae TEXT,
            responsavel TEXT,
            endereco TEXT,
            municipio TEXT,
            ibge TEXT,
            uf TEXT,
            cep TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS aih_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            created_by INTEGER NOT NULL,
            sinais TEXT,
            condicoes TEXT,
            provas TEXT,
            diagnostico TEXT,
            cid_principal TEXT,
            cid_secundario TEXT,
            cid_associado TEXT,
            especialidade TEXT,
            prioridade TEXT,
            descricao_procedimento TEXT,
            codigo_procedimento TEXT,
            clinica TEXT,
            carater TEXT,
            doc_prof TEXT,
            numero_doc_prof TEXT,
            nome_prof TEXT,
            data_solicitacao TEXT NOT NULL,
            tipo_acidente TEXT,
            cnpj_seguradora TEXT,
            cnpj_empresa TEXT,
            numero_bilhete TEXT,
            cnae TEXT,
            serie TEXT,
            cbor TEXT,
            vinculo_empresa TEXT,
            nome_autorizador TEXT,
            orgao_emissor TEXT,
            doc_autorizador TEXT,
            numero_doc_autorizador TEXT,
            data_autorizacao TEXT,
            numero_autorizacao TEXT,
            apa TEXT,
            secretaria_status TEXT NOT NULL DEFAULT 'pendente',
            secretaria_comment TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(created_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS scheduling_updates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            updated_by INTEGER NOT NULL,
            status TEXT NOT NULL,
            comentario TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(updated_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            aih_id INTEGER,
            uploaded_by INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(aih_id) REFERENCES aih_requests(id),
            FOREIGN KEY(uploaded_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS anesthetic_forms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            created_by INTEGER NOT NULL,
            data_avaliacao TEXT NOT NULL,
            profissional_nome TEXT,
            crm TEXT,
            idade TEXT,
            sexo TEXT,
            peso TEXT,
            altura TEXT,
            imc TEXT,
            pa TEXT,
            fc TEXT,
            spo2 TEXT,
            temp TEXT,
            fr TEXT,
            dor TEXT,
            cirurgia_procedimento TEXT,
            diagnostico_principal TEXT,
            medicacao_em_uso TEXT,
            medicacoes TEXT,
            medicacoes_outros TEXT,
            historico_nausea TEXT,
            alergias TEXT,
            historico_familiar TEXT,
            historico_familiar_tipo TEXT,
            jejum_liquido_horas TEXT,
            jejum_leite_materno_horas TEXT,
            jejum_leite_formula_horas TEXT,
            jejum_refeicao_leve_horas TEXT,
            jejum_refeicao_solida_horas TEXT,
            cirurgias_previas TEXT,
            transplante_renal TEXT,
            exames_laboratoriais TEXT,
            avaliacao_clinica TEXT,
            avaliacao_via_aerea TEXT,
            avaliacao_especialidade TEXT,
            exame_fisico TEXT,
            avaliacao_asa TEXT,
            conduta TEXT,
            liberado_cirurgia TEXT,
            planejamento_anestesico TEXT,
            recomendacoes TEXT,
            assinatura_data_hora TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(created_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS scheduling_financials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            updated_by INTEGER NOT NULL,
            honorarios_medicos TEXT NOT NULL,
            diaria_enfermaria TEXT NOT NULL,
            diaria_uti TEXT NOT NULL,
            insumo_farmacia TEXT NOT NULL,
            valor_opme_empresa_1 TEXT NOT NULL,
            valor_opme_empresa_2 TEXT NOT NULL,
            valor_opme_empresa_3 TEXT NOT NULL,
            monitorizacao TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(updated_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS scheduling_financial_attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            financial_id INTEGER NOT NULL,
            patient_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(financial_id) REFERENCES scheduling_financials(id),
            FOREIGN KEY(patient_id) REFERENCES patients(id)
        );

        CREATE TABLE IF NOT EXISTS queue_patient_status (
            patient_id INTEGER PRIMARY KEY,
            status TEXT NOT NULL,
            prontuario_snapshot TEXT,
            surgery_date TEXT,
            action_at TEXT,
            updated_by INTEGER NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(updated_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS queue_action_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            prontuario_snapshot TEXT,
            status TEXT NOT NULL,
            surgery_date TEXT,
            action_by INTEGER NOT NULL,
            action_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(action_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS secretaria_authorizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            aih_id INTEGER NOT NULL,
            patient_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            comment TEXT,
            numero_aih TEXT,
            data_emissao TEXT NOT NULL,
            attachment_original_name TEXT,
            attachment_stored_name TEXT,
            approved_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(aih_id) REFERENCES aih_requests(id),
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(approved_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS diretoria_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            comment TEXT,
            decided_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(decided_by) REFERENCES users(id)
        );
        
        CREATE TABLE IF NOT EXISTS doctor_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doctor_user_id INTEGER NOT NULL UNIQUE,
            uploaded_by INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(doctor_user_id) REFERENCES users(id),
            FOREIGN KEY(uploaded_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS authorizer_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            authorizer_user_id INTEGER NOT NULL UNIQUE,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(authorizer_user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS aih_authorizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            aih_id INTEGER NOT NULL UNIQUE,
            patient_id INTEGER NOT NULL,
            authorized_by INTEGER NOT NULL,
            signature_stored_name TEXT NOT NULL,
            signature_original_name TEXT NOT NULL,
            authorized_at TEXT NOT NULL,
            FOREIGN KEY(aih_id) REFERENCES aih_requests(id),
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(authorized_by) REFERENCES users(id)
        );


        CREATE TABLE IF NOT EXISTS anesthesist_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            anesthesist_user_id INTEGER NOT NULL UNIQUE,
            uploaded_by INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(anesthesist_user_id) REFERENCES users(id),
            FOREIGN KEY(uploaded_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            entity TEXT NOT NULL,
            entity_id TEXT,
            patient_id INTEGER,
            old_data TEXT,
            new_data TEXT,
            changed_by INTEGER NOT NULL,
            changed_at TEXT NOT NULL,
            FOREIGN KEY(patient_id) REFERENCES patients(id),
            FOREIGN KEY(changed_by) REFERENCES users(id)
        );
        """
    )

    table_columns = {
        "patients": [("cpf", "TEXT")],
        "aih_requests": [
            ("especialidade", "TEXT"),
            ("prioridade", "TEXT"),
            ("assinatura_stored_name", "TEXT"),
            ("final_pdf_stored_name", "TEXT"),
        ],
        "anesthetic_forms": [
            ("attachment_original_name", "TEXT"),
            ("attachment_stored_name", "TEXT"),
            ("assinatura_stored_name", "TEXT"),
        ],
        "queue_patient_status": [
            ("prontuario_snapshot", "TEXT"),
            ("surgery_date", "TEXT"),
            ("action_at", "TEXT"),
        ],
    }
    for table, columns in table_columns.items():
        existing = {row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
        for column, definition in columns:
            if column not in existing:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    admin = db.execute("SELECT id FROM users WHERE username='admin'").fetchone()
    if not admin:
        db.execute(
            "INSERT INTO users (username, full_name, role, password_hash, created_at) VALUES (?,?,?,?,?)",
            ("admin", "Administrador Master", "adm", generate_password_hash("admin123"), iso_now()),
        )

    db.commit()
    db.close()

def maybe_finalize_aih_pdf(aih_id, db):
    row = db.execute(
        """
        SELECT a.*, p.prontuario
        FROM aih_requests a
        JOIN patients p ON p.id = a.patient_id
        WHERE a.id=?
        """,
        (aih_id,),
    ).fetchone()
    if not row:
        return

    already = (row["final_pdf_stored_name"] or "").strip()
    if already:
        return

    autorizacao = db.execute(
        "SELECT * FROM aih_authorizations WHERE aih_id=?",
        (aih_id,),
    ).fetchone()

    if not (row["assinatura_stored_name"] and autorizacao and (row["secretaria_status"] or "").lower() == "autorizada"):
        return

    try:
        dados = dict(row)
        dados["autorizador_assinatura_stored_name"] = autorizacao["signature_stored_name"]
        pdf_buffer = gerar_pdf_aih(dados)
        prontuario = (row["prontuario"] or "sem_prontuario").replace("/", "-")
        stored_name = f"{aih_id}_{secure_filename(prontuario)}.pdf"
        with open(UPLOAD_DIR / stored_name, "wb") as fp:
            fp.write(pdf_buffer.read())

        db.execute(
            "UPDATE aih_requests SET final_pdf_stored_name=? WHERE id=?",
            (stored_name, aih_id),
        )
    except Exception:
        return


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*allowed):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            if user["role"] not in allowed and user["role"] != "adm":
                flash("Você não tem permissão para acessar esta área.", "danger")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)

        return wrapped

    return decorator


@app.context_processor
def inject_globals():
    return {
        "logged_user": current_user(),
        "ROLES": ROLES,
        "today": date.today().isoformat(),
        "status_options": STATUS_OPTIONS,
        "specialty_options": SPECIALTY_OPTIONS,
        "medication_options": MEDICATION_OPTIONS,
        "planejamento_options": PLANEJAMENTO_OPTIONS,
        "revisao_sistemas_opcoes": REVISAO_SISTEMAS_OPCOES,
        "via_aerea_opcoes": VIA_AEREA_OPCOES,
    }


@app.route("/")
def home():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            flash("Bem-vindo(a)!", "success")
            return redirect(url_for("dashboard"))
        flash("Usuário ou senha inválidos.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Sessão finalizada.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    filters = {
        "name": request.args.get("name", "").strip(),
        "date": request.args.get("date", "").strip(),
        "prontuario": request.args.get("prontuario", "").strip(),
        "especialidade": request.args.get("especialidade", "").strip().lower(),
        "etapa": request.args.get("etapa", "").strip().lower(),
    }
    counts = {
        "patients": db.execute("SELECT COUNT(*) c FROM patients").fetchone()["c"],
        "aih": db.execute("SELECT COUNT(*) c FROM aih_requests").fetchone()["c"],
        "fichas_anestesicas": db.execute("SELECT COUNT(*) c FROM anesthetic_forms").fetchone()["c"],
    }
    patients = db.execute(
        """
        SELECT p.*,
               (SELECT a.especialidade FROM aih_requests a WHERE a.patient_id = p.id ORDER BY a.id DESC LIMIT 1) as especialidade,
               (SELECT status FROM scheduling_updates s WHERE s.patient_id = p.id ORDER BY s.id DESC LIMIT 1) as status_atual,
               (SELECT a.id FROM aih_requests a WHERE a.patient_id = p.id ORDER BY a.id DESC LIMIT 1) as aih_id,
               (SELECT a.apa FROM aih_requests a WHERE a.patient_id = p.id ORDER BY a.id DESC LIMIT 1) as aih_apa,
               (SELECT a.secretaria_status FROM aih_requests a WHERE a.patient_id = p.id ORDER BY a.id DESC LIMIT 1) as secretaria_status,
               (SELECT d.status FROM diretoria_decisions d WHERE d.patient_id = p.id ORDER BY d.id DESC LIMIT 1) as diretoria_status,
               (SELECT COUNT(*) FROM anesthetic_forms af WHERE af.patient_id = p.id) as apa_count
        FROM patients p
        ORDER BY p.id DESC
        LIMIT 20
        """
    ).fetchall()

    parsed_patients = []
    for row in patients:
        p = dict(row)
        p["dot_aih"] = "green" if p.get("aih_id") else "red"

        status_atual = (p.get("status_atual") or "").strip().lower()
        if status_atual in ["agendado"]:
            p["dot_agendamento"] = "green"
        elif status_atual in ["aguardando agendamento", "sem contato"]:
            p["dot_agendamento"] = "yellow"
        elif status_atual in ["óbito", "obito", "desistência", "desistencia", "outros"]:
            p["dot_agendamento"] = "red"
        else:
            p["dot_agendamento"] = "yellow"

        precisa_apa = (p.get("aih_apa") or "").strip().upper() == "SIM"
        if not p.get("aih_id"):
            p["dot_apa"] = "yellow"
        elif not precisa_apa:
            p["dot_apa"] = "green"
        else:
            p["dot_apa"] = "green" if (p.get("apa_count") or 0) > 0 else "yellow"

        secretaria_status = (p.get("secretaria_status") or "").strip().lower()
        if secretaria_status == "autorizada":
            p["dot_secretaria"] = "green"
        elif secretaria_status == "recusada":
            p["dot_secretaria"] = "red"
        else:
            p["dot_secretaria"] = "yellow"

        diretoria_status = (p.get("diretoria_status") or "").strip().lower()
        if diretoria_status == "aprovado":
            p["dot_diretoria"] = "green"
        elif diretoria_status == "recusado":
            p["dot_diretoria"] = "red"
        else:
            p["dot_diretoria"] = "yellow"

        parsed_patients.append(p)

    filtered = []
    for p in parsed_patients:
        if filters["name"] and filters["name"].lower() not in (p.get("nome_paciente") or "").lower():
            continue
        if filters["date"] and filters["date"] not in (p.get("created_at") or ""):
            continue
        if filters["prontuario"] and filters["prontuario"].lower() not in (p.get("prontuario") or "").lower():
            continue
        if filters["especialidade"] and filters["especialidade"] not in (p.get("especialidade") or "").lower():
            continue
        if filters["etapa"]:
            etapa_map = {
                "aih": p["dot_aih"],
                "apa": p["dot_apa"],
                "secretaria": p["dot_secretaria"],
                "agendamento": p["dot_agendamento"],
                "diretoria": p["dot_diretoria"],
            }
            matched = any(filters["etapa"] in f"{k}:{v}" for k, v in etapa_map.items())
            if not matched:
                continue
        filtered.append(p)

    return render_template("dashboard.html", counts=counts, patients=filtered, filters=filters)


def calc_age(data_nascimento):
    if not data_nascimento:
        return 0
    try:
        born = datetime.strptime(str(data_nascimento), "%Y-%m-%d").date()
    except ValueError:
        return 0
    today = date.today()
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


@app.route("/queue")
@role_required("agendamento", "secretaria")
def priority_queue():
    db = get_db()
    filters = {
        "name": request.args.get("name", "").strip(),
        "date": request.args.get("date", "").strip(),
        "prontuario": request.args.get("prontuario", "").strip(),
        "especialidade": request.args.get("especialidade", "").strip().lower(),
    }
    rows = db.execute(
        """
        SELECT p.id,
               p.nome_paciente,
               p.prontuario,
               p.data_nascimento,
               a.especialidade,
               a.prioridade,
               q.status as queue_status,
               q.updated_at as queue_updated_at,
               q.surgery_date,
               q.action_at
        FROM patients p
        LEFT JOIN aih_requests a ON a.id = (
            SELECT ax.id
            FROM aih_requests ax
            WHERE ax.patient_id = p.id
            ORDER BY ax.id DESC
            LIMIT 1
        )
        LEFT JOIN queue_patient_status q ON q.patient_id = p.id
        WHERE (q.status IS NULL OR q.status NOT IN ('realizado', 'cancelado'))
        """
    ).fetchall()

    queue = []
    for row in rows:
        item = dict(row)
        item["idade"] = calc_age(item.get("data_nascimento"))
        item["is_prioridade"] = (item.get("prioridade") or "").upper() == "SIM"
        item["is_oncologia"] = (item.get("especialidade") or "").upper() == "ONCOLOGIA"
        queue.append(item)

    filtered_queue = []
    for item in queue:
        if filters["name"] and filters["name"].lower() not in (item.get("nome_paciente") or "").lower():
            continue
        if filters["date"]:
            hay = f"{item.get('action_at') or ''} {item.get('surgery_date') or ''}".strip()
            if filters["date"] not in hay:
                continue
        if filters["prontuario"] and filters["prontuario"].lower() not in (item.get("prontuario") or "").lower():
            continue
        if filters["especialidade"] and filters["especialidade"] not in (item.get("especialidade") or "").lower():
            continue

        filtered_queue.append(item)

    filtered_queue.sort(
        key=lambda x: (
            1 if x["is_prioridade"] else 0,
            1 if x["is_oncologia"] else 0,
            x["idade"],
            -x["id"],
        ),
        reverse=True,
    )
    return render_template("queue.html", queue=filtered_queue, filters=filters)


@app.route("/queue/<int:patient_id>/status", methods=["POST"])
@role_required("agendamento")
def queue_update_status(patient_id):
    if current_user()["role"] != "agendamento":
        flash("Somente o setor de agendamento pode executar realizado/cancelado.", "danger")
        return redirect(url_for("priority_queue"))

    status = request.form.get("status", "").strip().lower()
    if status not in ["realizado", "cancelado"]:
        flash("Status inválido para a fila.", "danger")
        return redirect(url_for("priority_queue"))

    db = get_db()
    patient = db.execute("SELECT id, prontuario FROM patients WHERE id=?", (patient_id,)).fetchone()
    if not patient:
        flash("Paciente não encontrado.", "danger")
        return redirect(url_for("priority_queue"))

    before = db.execute("SELECT status, surgery_date FROM queue_patient_status WHERE patient_id=?", (patient_id,)).fetchone()
    surgery_date = (request.form.get("surgery_date") or "").strip()
    if status == "realizado" and not surgery_date:
        surgery_date = date.today().isoformat()
    if status == "cancelado":
        surgery_date = ""

    action_at = iso_now()

    db.execute(
        """
        INSERT INTO queue_patient_status (patient_id, status, prontuario_snapshot, surgery_date, action_at, updated_by, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(patient_id) DO UPDATE SET
            status=excluded.status,
            prontuario_snapshot=excluded.prontuario_snapshot,
            surgery_date=excluded.surgery_date,
            action_at=excluded.action_at,
            updated_by=excluded.updated_by,
            updated_at=excluded.updated_at
        """,
        (patient_id, status, patient["prontuario"], surgery_date or None, action_at, current_user()["id"], action_at),
    )
    db.execute(
        """
        INSERT INTO queue_action_logs (patient_id, prontuario_snapshot, status, surgery_date, action_by, action_at)
        VALUES (?,?,?,?,?,?)
        """,
        (patient_id, patient["prontuario"], status, surgery_date or None, current_user()["id"], action_at),
    )
    log_audit(
        "update",
        "queue_status",
        patient_id,
        old_data=dict(before) if before else {},
        new_data={"status": status, "surgery_date": surgery_date or None},
        patient_id=patient_id,
    )
    db.commit()
    flash(f"Paciente marcado como {status} na fila.", "success")
    return redirect(url_for("priority_queue"))


@app.route("/secretaria/aih-pendentes")
@role_required("secretaria")
def secretaria_pending_aih():
    db = get_db()
    pending = db.execute(
        """
        SELECT a.*, p.nome_paciente, p.prontuario
        FROM aih_requests a
        JOIN patients p ON p.id = a.patient_id
        WHERE a.secretaria_status = 'pendente'
        ORDER BY a.id DESC
        """
    ).fetchall()
    return render_template("secretaria_pending.html", pending_aihs=pending)




@app.route("/setores/dashboard")
@role_required("diretoria", "secretaria", "agendamento")
def sector_dashboard():
    db = get_db()

    # Último status de agendamento por paciente
    scheduling_status_counts = {
        "agendado": 0,
        "aguardando agendamento": 0,
        "sem contato": 0,
        "óbito": 0,
        "desistência": 0,
        "outros": 0,
        "sem status": 0,
    }
    latest_sched = db.execute(
        """
        SELECT p.id,
               (SELECT s.status FROM scheduling_updates s WHERE s.patient_id = p.id ORDER BY s.id DESC LIMIT 1) AS status_atual
        FROM patients p
        """
    ).fetchall()
    for row in latest_sched:
        status = (row["status_atual"] or "").strip().lower()
        if status in scheduling_status_counts:
            scheduling_status_counts[status] += 1
        elif not status:
            scheduling_status_counts["sem status"] += 1
        else:
            scheduling_status_counts["outros"] += 1

    # Pendências por setor
    pending_secretaria = db.execute(
        "SELECT COUNT(*) c FROM aih_requests WHERE secretaria_status='pendente'"
    ).fetchone()["c"]

    pending_diretoria = db.execute(
        """
        SELECT COUNT(*) c
        FROM patients p
        WHERE COALESCE(
            (SELECT d.status FROM diretoria_decisions d WHERE d.patient_id = p.id ORDER BY d.id DESC LIMIT 1),
            'pendente'
        ) = 'pendente'
        """
    ).fetchone()["c"]

    pending_agendamento = db.execute(
        """
        SELECT COUNT(*) c
        FROM patients p
        WHERE COALESCE(
            (SELECT s.status FROM scheduling_updates s WHERE s.patient_id = p.id ORDER BY s.id DESC LIMIT 1),
            ''
        ) IN ('', 'aguardando agendamento', 'sem contato')
        """
    ).fetchone()["c"]

    pending_apa = db.execute(
        """
        SELECT COUNT(*) c
        FROM aih_requests a
        WHERE a.id = (
            SELECT ax.id FROM aih_requests ax
            WHERE ax.patient_id = a.patient_id
            ORDER BY ax.id DESC LIMIT 1
        )
          AND UPPER(COALESCE(a.apa, 'NAO')) = 'SIM'
          AND (SELECT COUNT(*) FROM anesthetic_forms af WHERE af.patient_id = a.patient_id) = 0
        """
    ).fetchone()["c"]

    pending_by_sector = {
        "Agendamento": pending_agendamento,
        "Secretaria": pending_secretaria,
        "Diretoria": pending_diretoria,
        "APA": pending_apa,
    }

    aih_by_specialty_rows = db.execute(
        """
        SELECT COALESCE(NULLIF(TRIM(especialidade), ''), 'SEM ESPECIALIDADE') AS especialidade,
               COUNT(*) AS total
        FROM aih_requests
        GROUP BY COALESCE(NULLIF(TRIM(especialidade), ''), 'SEM ESPECIALIDADE')
        ORDER BY total DESC
        LIMIT 10
        """
    ).fetchall()
    aih_by_specialty = {row["especialidade"]: row["total"] for row in aih_by_specialty_rows}

    general_counts = {
        "Pacientes": db.execute("SELECT COUNT(*) c FROM patients").fetchone()["c"],
        "AIH": db.execute("SELECT COUNT(*) c FROM aih_requests").fetchone()["c"],
        "Fichas APA": db.execute("SELECT COUNT(*) c FROM anesthetic_forms").fetchone()["c"],
        "Fila ativa": db.execute(
            "SELECT COUNT(*) c FROM patients p LEFT JOIN queue_patient_status q ON q.patient_id = p.id WHERE q.status IS NULL OR q.status NOT IN ('realizado', 'cancelado')"
        ).fetchone()["c"],
    }

    return render_template(
        "sector_dashboard.html",
        scheduling_status_counts=scheduling_status_counts,
        pending_by_sector=pending_by_sector,
        aih_by_specialty=aih_by_specialty,
        general_counts=general_counts,
    )

@app.route("/diretoria/pacientes")
@role_required("diretoria")
def diretoria_patients():
    db = get_db()
    patients = db.execute(
        """
        SELECT p.id, p.nome_paciente, p.prontuario,
               (SELECT a.especialidade FROM aih_requests a WHERE a.patient_id=p.id ORDER BY a.id DESC LIMIT 1) as especialidade,
               (SELECT d.status FROM diretoria_decisions d WHERE d.patient_id=p.id ORDER BY d.id DESC LIMIT 1) as diretoria_status,
               (SELECT d.created_at FROM diretoria_decisions d WHERE d.patient_id=p.id ORDER BY d.id DESC LIMIT 1) as diretoria_data
        FROM patients p
        ORDER BY p.id DESC
        """
    ).fetchall()
    return render_template("diretoria_patients.html", patients=patients)


@app.route("/diretoria/pacientes/<int:patient_id>/decisao", methods=["POST"])
@role_required("diretoria")
def diretoria_decide(patient_id):
    if current_user()["role"] != "diretoria":
        flash("Somente a diretoria pode executar essa ação.", "danger")
        return redirect(url_for("diretoria_patients"))

    status = (request.form.get("status") or "").strip().lower()
    if status not in ["aprovado", "recusado"]:
        flash("Status inválido para decisão da diretoria.", "danger")
        return redirect(url_for("diretoria_patients"))

    db = get_db()
    before = db.execute("SELECT status, comment FROM diretoria_decisions WHERE patient_id=? ORDER BY id DESC LIMIT 1", (patient_id,)).fetchone()
    exists = db.execute("SELECT id FROM patients WHERE id=?", (patient_id,)).fetchone()
    if not exists:
        flash("Paciente não encontrado.", "danger")
        return redirect(url_for("diretoria_patients"))

    db.execute(
        """
        INSERT INTO diretoria_decisions (patient_id, status, comment, decided_by, created_at)
        VALUES (?,?,?,?,?)
        """,
        (patient_id, status, (request.form.get("comment") or "").strip(), current_user()["id"], iso_now()),
    )
    log_audit(
        "update",
        "diretoria_decision",
        patient_id,
        old_data=dict(before) if before else {},
        new_data={"status": status, "comment": (request.form.get("comment") or "").strip()},
        patient_id=patient_id,
    )
    db.commit()
    flash("Decisão da diretoria registrada.", "success")
    return redirect(url_for("diretoria_patients"))


@app.route("/admin/users", methods=["GET", "POST"])
@role_required("adm")
def admin_users():
    db = get_db()
    if request.method == "POST":
        username = request.form["username"].strip()
        full_name = request.form["full_name"].strip()
        role = request.form["role"]
        password = request.form["password"]
        if role not in ROLES:
            flash("Perfil inválido", "danger")
        else:
            try:
                db.execute(
                    "INSERT INTO users (username, full_name, role, password_hash, created_at) VALUES (?,?,?,?,?)",
                    (username, full_name, role, generate_password_hash(password), iso_now()),
                )
                db.commit()
                flash("Usuário criado.", "success")
            except sqlite3.IntegrityError:
                flash("Usuário já existe.", "danger")
    users = db.execute("SELECT id, username, full_name, role, created_at FROM users ORDER BY id DESC").fetchall()


    doctors = [u for u in users if u["role"] == "medico"]
    signatures = db.execute(
        """
        SELECT ds.*, u.full_name AS doctor_name
        FROM doctor_signatures ds
        JOIN users u ON u.id = ds.doctor_user_id
        ORDER BY ds.id DESC
        """
).fetchall()
    authorizers = [u for u in users if u["role"] == "autorizador"]
    anesthesists = [u for u in users if u["role"] == "anestesista"]
    authorizer_signatures = db.execute(
        """
        SELECT s.*, u.full_name AS user_name
        FROM authorizer_signatures s
        JOIN users u ON u.id = s.authorizer_user_id
        ORDER BY s.id DESC
        """
    ).fetchall()
    anesthesist_signatures = db.execute(
        """
        SELECT s.*, u.full_name AS user_name
        FROM anesthesist_signatures s
        JOIN users u ON u.id = s.anesthesist_user_id
        ORDER BY s.id DESC
        """
    ).fetchall()
    return render_template(
        "admin_users.html",
        users=users,
        doctors=doctors,
        signatures=signatures,
        authorizers=authorizers,
        authorizer_signatures=authorizer_signatures,
        anesthesists=anesthesists,
        anesthesist_signatures=anesthesist_signatures,
    )


@app.route("/admin/signatures", methods=["POST"])
@role_required("adm")
def admin_upload_signature():
    doctor_user_id = (request.form.get("doctor_user_id") or "").strip()
    signature = request.files.get("signature_file")

    if not doctor_user_id.isdigit():
        flash("Selecione um médico válido.", "danger")
        return redirect(url_for("admin_users"))

    if not signature or not signature.filename:
        flash("Envie a imagem da assinatura.", "danger")
        return redirect(url_for("admin_users"))

    db = get_db()
    doctor = db.execute("SELECT id, role FROM users WHERE id=?", (int(doctor_user_id),)).fetchone()
    if not doctor or doctor["role"] != "medico":
        flash("A assinatura só pode ser vinculada a usuários médicos.", "danger")
        return redirect(url_for("admin_users"))

    original = signature.filename
    stored = f"sig_{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(original)}"
    signature.save(UPLOAD_DIR / stored)

    db.execute(
        """
        INSERT INTO doctor_signatures (doctor_user_id, uploaded_by, original_name, stored_name, created_at)
        VALUES (?,?,?,?,?)
        ON CONFLICT(doctor_user_id) DO UPDATE SET
            uploaded_by=excluded.uploaded_by,
            original_name=excluded.original_name,
            stored_name=excluded.stored_name,
            created_at=excluded.created_at
        """,
        (int(doctor_user_id), current_user()["id"], original, stored, iso_now()),
    )
    log_audit("update", "doctor_signature", doctor_user_id, old_data=None, new_data={"stored_name": stored})
    db.commit()
    flash("Assinatura médica salva com sucesso.", "success")
    return redirect(url_for("admin_users"))

@app.route("/admin/signatures/authorizer", methods=["POST"])
@role_required("adm")
def admin_upload_authorizer_signature():
    user_id = (request.form.get("authorizer_user_id") or "").strip()
    signature = request.files.get("authorizer_signature_file")
    if not user_id.isdigit() or not signature or not signature.filename:
        flash("Selecione autorizador e arquivo de assinatura.", "danger")
        return redirect(url_for("admin_users"))

    db = get_db()
    profile = db.execute("SELECT id, role FROM users WHERE id=?", (int(user_id),)).fetchone()
    if not profile or profile["role"] != "autorizador":
        flash("A assinatura deve ser vinculada a um usuário autorizador.", "danger")
        return redirect(url_for("admin_users"))

    original = signature.filename
    stored = f"authsig_{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(original)}"
    signature.save(UPLOAD_DIR / stored)
    db.execute(
        """
        INSERT INTO authorizer_signatures (authorizer_user_id, original_name, stored_name, created_at)
        VALUES (?,?,?,?)
        ON CONFLICT(authorizer_user_id) DO UPDATE SET
            original_name=excluded.original_name,
            stored_name=excluded.stored_name,
            created_at=excluded.created_at
        """,
        (int(user_id), original, stored, iso_now()),
    )
    log_audit("update", "authorizer_signature", user_id, old_data=None, new_data={"stored_name": stored})
    db.commit()
    flash("Assinatura do autorizador salva.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/signatures/anesthesist", methods=["POST"])
@role_required("adm")
def admin_upload_anesthesist_signature():
    user_id = (request.form.get("anesthesist_user_id") or "").strip()
    signature = request.files.get("anesthesist_signature_file")
    if not user_id.isdigit() or not signature or not signature.filename:
        flash("Selecione anestesista e arquivo de assinatura.", "danger")
        return redirect(url_for("admin_users"))

    db = get_db()
    profile = db.execute("SELECT id, role FROM users WHERE id=?", (int(user_id),)).fetchone()
    if not profile or profile["role"] != "anestesista":
        flash("A assinatura deve ser vinculada a um usuário anestesista.", "danger")
        return redirect(url_for("admin_users"))

    original = signature.filename
    stored = f"anestsig_{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(original)}"
    signature.save(UPLOAD_DIR / stored)
    db.execute(
        """
        INSERT INTO anesthesist_signatures (anesthesist_user_id, uploaded_by, original_name, stored_name, created_at)
        VALUES (?,?,?,?,?)
        ON CONFLICT(anesthesist_user_id) DO UPDATE SET
            uploaded_by=excluded.uploaded_by,
            original_name=excluded.original_name,
            stored_name=excluded.stored_name,
            created_at=excluded.created_at
        """,
        (int(user_id), current_user()["id"], original, stored, iso_now()),
    )
    log_audit("update", "anesthesist_signature", user_id, old_data=None, new_data={"stored_name": stored})
    db.commit()
    flash("Assinatura do anestesista salva.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/update", methods=["POST"])
@role_required("adm")
def admin_update_user(user_id):
    db = get_db()
    current = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not current:
        flash("Usuário não encontrado.", "danger")
        return redirect(url_for("admin_users"))

    username = request.form["username"].strip()
    full_name = request.form["full_name"].strip()
    role = request.form["role"]
    new_password = request.form.get("new_password", "").strip()

    if role not in ROLES:
        flash("Perfil inválido.", "danger")
        return redirect(url_for("admin_users"))

    try:
        db.execute(
            "UPDATE users SET username=?, full_name=?, role=? WHERE id=?",
            (username, full_name, role, user_id),
        )
        if new_password:
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), user_id))
        db.commit()
        flash("Usuário atualizado com sucesso.", "success")
    except sqlite3.IntegrityError:
        flash("Não foi possível atualizar: nome de usuário já existe.", "danger")

    return redirect(url_for("admin_users"))


@app.route("/patients/<int:patient_id>")
@login_required
def patient_detail(patient_id):
    db = get_db()
    patient = db.execute("SELECT * FROM patients WHERE id=?", (patient_id,)).fetchone()
    if not patient:
        flash("Paciente não encontrado.", "danger")
        return redirect(url_for("dashboard"))

    aihs = db.execute("SELECT * FROM aih_requests WHERE patient_id=? ORDER BY id DESC", (patient_id,)).fetchall()
    schedules = db.execute("SELECT * FROM scheduling_updates WHERE patient_id=? ORDER BY id DESC", (patient_id,)).fetchall()
    attachments = db.execute("SELECT * FROM attachments WHERE patient_id=? ORDER BY id DESC", (patient_id,)).fetchall()
    scheduling_financial = db.execute(
        "SELECT * FROM scheduling_financials WHERE patient_id=? ORDER BY id DESC LIMIT 1",
        (patient_id,),
    ).fetchone()
    financial_attachments = []
    financial_total = None
    if scheduling_financial:
        financial_attachments = db.execute(
            "SELECT * FROM scheduling_financial_attachments WHERE financial_id=? ORDER BY id DESC",
            (scheduling_financial["id"],),
        ).fetchall()
        if not financial_attachments:
            financial_attachments = [
                {
                    "original_name": scheduling_financial["original_name"],
                    "stored_name": scheduling_financial["stored_name"],
                }
            ]
        total = (
            parse_brl_value(scheduling_financial["honorarios_medicos"])
            + parse_brl_value(scheduling_financial["diaria_enfermaria"])
            + parse_brl_value(scheduling_financial["diaria_uti"])
            + parse_brl_value(scheduling_financial["insumo_farmacia"])
            + parse_brl_value(scheduling_financial["monitorizacao"])
        )
        financial_total = format_brl_value(total)
    queue_record = db.execute(
        """
        SELECT q.*, u.full_name as updated_by_name
        FROM queue_patient_status q
        LEFT JOIN users u ON u.id = q.updated_by
        WHERE q.patient_id=?
        """,
        (patient_id,),
    ).fetchone()
    queue_logs = db.execute(
        """
        SELECT l.*, u.full_name as action_by_name
        FROM queue_action_logs l
        LEFT JOIN users u ON u.id = l.action_by
        WHERE l.patient_id=?
        ORDER BY l.id DESC
        """,
        (patient_id,),
    ).fetchall()
    secretaria_authorizations = db.execute(
        """
        SELECT sa.*, u.full_name as approved_by_name
        FROM secretaria_authorizations sa
        LEFT JOIN users u ON u.id = sa.approved_by
        WHERE sa.patient_id=?
        ORDER BY sa.id DESC
        """,
        (patient_id,),
    ).fetchall()
    diretoria_decisions = db.execute(
        """
        SELECT d.*, u.full_name as decided_by_name
        FROM diretoria_decisions d
        LEFT JOIN users u ON u.id = d.decided_by
        WHERE d.patient_id=?
        ORDER BY d.id DESC
        """,
        (patient_id,),
    ).fetchall()
    anesthetic_forms = db.execute(
        "SELECT * FROM anesthetic_forms WHERE patient_id=? ORDER BY id DESC",
        (patient_id,),
    ).fetchall()
    audit_logs = db.execute(
        """
        SELECT l.*, u.full_name AS changed_by_name
        FROM audit_logs l
        LEFT JOIN users u ON u.id = l.changed_by
        WHERE l.patient_id=?
        ORDER BY l.id DESC
        """,
        (patient_id,),
    ).fetchall()

    parsed_forms = []
    can_view_status = current_user()["role"] not in ["medico", "anestesista", "autorizador"]
    for form in anesthetic_forms:
        row = dict(form)
        for list_field in ["medicacoes", "planejamento_anestesico"]:
            if row.get(list_field):
                row[list_field] = json.loads(row[list_field])
            else:
                row[list_field] = []

        for obj_field in ["avaliacao_clinica", "avaliacao_via_aerea"]:
            raw = row.get(obj_field)
            if raw and str(raw).strip().startswith("{"):
                row[obj_field] = json.loads(raw)
            else:
                row[obj_field] = {"observacoes": raw or ""}
        parsed_forms.append(row)

    parsed_audit_logs = []
    for log in audit_logs:
        item = dict(log)
        item["old_data"] = json.loads(item["old_data"]) if item.get("old_data") else {}
        item["new_data"] = json.loads(item["new_data"]) if item.get("new_data") else {}
        parsed_audit_logs.append(item)

    return render_template(
        "patient_detail.html",
        patient=patient,
        aihs=aihs,
        schedules=schedules,
        attachments=attachments,
        scheduling_financial=scheduling_financial,
        financial_attachments=financial_attachments,
        financial_total=financial_total,
        queue_record=queue_record,
        queue_logs=queue_logs,
        audit_logs=parsed_audit_logs,
        secretaria_authorizations=secretaria_authorizations,
        diretoria_decisions=diretoria_decisions,
        anesthetic_forms=parsed_forms,
        patient_age=calc_age(patient["data_nascimento"]),
        can_view_status=can_view_status,
        can_manage_schedule=current_user()["role"] in ["agendamento", "adm"],
        can_view_schedule=current_user()["role"] in ["agendamento", "secretaria", "adm", "diretoria"],
        can_view_financial=current_user()["role"] in ["agendamento", "secretaria", "adm", "diretoria"],
        can_edit_apa=current_user()["role"] in ["anestesista", "adm"],
        can_view_attachments=current_user()["role"] in ["adm", "secretaria", "agendamento", "diretoria"],
    )


@app.route("/aih/new", methods=["GET", "POST"])
@role_required("medico")
def create_aih():
    if request.method == "POST":
        db = get_db()
        fields = request.form.to_dict()
        required_aih_fields = {
            "nome_paciente": "Nome do paciente",
            "data_nascimento": "Data de nascimento",
            "cpf": "CPF",
            "sexo": "Sexo",
            "telefone1": "Telefone",
            "prontuario": "Prontuário",
            "raca_cor": "Raça/Cor",
            "endereco": "Endereço",
            "cid_principal": "CID 1",
            "cid_secundario": "CID 2",
            "sinais": "Sinais e sintomas",
            "condicoes": "Condições",
            "provas": "Prova diagnóstica",
            "diagnostico": "Diagnóstico inicial",
            "especialidade": "Especialidade",
            "prioridade": "Prioridade",
            "carater": "Caráter de internação",
            "apa": "Necessita APA",
        }
        missing = [label for key, label in required_aih_fields.items() if not (fields.get(key) or "").strip()]
        if fields.get("especialidade") and fields["especialidade"] not in SPECIALTY_OPTIONS:
            missing.append("Especialidade inválida")
        if fields.get("prioridade") and fields["prioridade"] not in ["SIM", "NÃO"]:
            missing.append("Prioridade inválida")
        if fields.get("carater") and fields["carater"] not in ["ELETIVO", "URGÊNCIA"]:
            missing.append("Caráter de internação inválido")
        if missing:
            flash("Campos obrigatórios pendentes: " + ", ".join(missing), "danger")
            return render_template("aih_form.html")

        signature = db.execute(
            "SELECT stored_name FROM doctor_signatures WHERE doctor_user_id=?",
            (current_user()["id"],),
        ).fetchone()
        if not signature:
            flash("Este médico não possui assinatura cadastrada. Solicite ao ADM o cadastro da assinatura.", "danger")
            return render_template("aih_form.html")

        db.execute(
            """
            INSERT INTO patients (
                nome_paciente, prontuario, cpf, cns, data_nascimento, sexo, raca_cor, etnia, telefone1, telefone2,
                nome_mae, responsavel, endereco, municipio, ibge, uf, cep, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                fields.get("nome_paciente"),
                fields.get("prontuario"),
                fields.get("cpf"),
                fields.get("cns"),
                fields.get("data_nascimento"),
                fields.get("sexo"),
                fields.get("raca_cor"),
                fields.get("etnia"),
                fields.get("telefone1"),
                fields.get("telefone2"),
                fields.get("nome_mae"),
                fields.get("responsavel"),
                fields.get("endereco"),
                fields.get("municipio"),
                fields.get("ibge"),
                fields.get("uf"),
                fields.get("cep"),
                iso_now(),
            ),
        )
        patient_id = db.execute("SELECT last_insert_rowid() id").fetchone()["id"]

        db.execute(
            """
            INSERT INTO aih_requests (
                patient_id, created_by, sinais, condicoes, provas, diagnostico, cid_principal, cid_secundario, cid_associado,
                descricao_procedimento, codigo_procedimento, clinica, carater, doc_prof, numero_doc_prof, nome_prof,
                data_solicitacao, tipo_acidente, cnpj_seguradora, cnpj_empresa, numero_bilhete, cnae, serie, cbor,
                vinculo_empresa, nome_autorizador, orgao_emissor, doc_autorizador, numero_doc_autorizador, data_autorizacao,
                numero_autorizacao, apa, especialidade, prioridade, assinatura_stored_name, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                patient_id,
                current_user()["id"],
                fields.get("sinais"),
                fields.get("condicoes"),
                fields.get("provas"),
                fields.get("diagnostico"),
                fields.get("cid_principal"),
                fields.get("cid_secundario"),
                fields.get("cid_associado"),
                fields.get("descricao_procedimento"),
                fields.get("codigo_procedimento"),
                fields.get("clinica"),
                fields.get("carater"),
                fields.get("doc_prof"),
                fields.get("numero_doc_prof"),
                fields.get("nome_prof"),
                iso_now(),
                fields.get("tipo_acidente"),
                fields.get("cnpj_seguradora"),
                fields.get("cnpj_empresa"),
                fields.get("numero_bilhete"),
                fields.get("cnae"),
                fields.get("serie"),
                fields.get("cbor"),
                fields.get("vinculo_empresa"),
                fields.get("nome_autorizador"),
                fields.get("orgao_emissor"),
                fields.get("doc_autorizador"),
                fields.get("numero_doc_autorizador"),
                date.today().isoformat(),
                fields.get("numero_autorizacao"),
                fields.get("apa"),
                fields.get("especialidade"),
                fields.get("prioridade"),
                signature["stored_name"],
                iso_now(),
            ),
        )
        aih_id = db.execute("SELECT last_insert_rowid() id").fetchone()["id"]

        for file in request.files.getlist("files"):
            if file and file.filename:
                original = file.filename
                stored = f"{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(original)}"
                file.save(UPLOAD_DIR / stored)
                db.execute(
                    "INSERT INTO attachments (patient_id, aih_id, uploaded_by, original_name, stored_name, uploaded_at) VALUES (?,?,?,?,?,?)",
                    (patient_id, aih_id, current_user()["id"], original, stored, iso_now()),
                )

        log_audit(
            "create",
            "aih_request",
            aih_id,
            old_data=None,
            new_data={"patient_id": patient_id, "especialidade": fields.get("especialidade"), "apa": fields.get("apa")},
            patient_id=patient_id,
        )

        db.commit()
        flash("AIH criada e vinculada ao paciente.", "success")
        return redirect(url_for("patient_detail", patient_id=patient_id))

    return render_template("aih_form.html")


@app.route("/aih/<int:aih_id>/secretaria", methods=["POST"])
@role_required("secretaria")
def secretaria_approve(aih_id):
    status = request.form["secretaria_status"]
    comment = request.form.get("secretaria_comment", "")
    numero_aih = (request.form.get("numero_aih") or "").strip()
    data_emissao = request.form.get("data_emissao") or date.today().isoformat()
    file = request.files.get("secretaria_file")
    if status not in ["autorizada", "recusada"]:
        flash("Status inválido.", "danger")
        return redirect(request.referrer or url_for("dashboard"))

    if status == "autorizada" and not numero_aih:
        flash("Informe o Nº da AIH para autorização.", "danger")
        return redirect(request.referrer or url_for("dashboard"))

    attachment_original = None
    attachment_stored = None
    if file and file.filename:
        attachment_original = file.filename
        attachment_stored = f"{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(attachment_original)}"
        file.save(UPLOAD_DIR / attachment_stored)

    db = get_db()
    current = db.execute("SELECT patient_id, secretaria_status, secretaria_comment, numero_autorizacao FROM aih_requests WHERE id=?", (aih_id,)).fetchone()
    if not current:
        flash("AIH não encontrada.", "danger")
        return redirect(request.referrer or url_for("dashboard"))

    db.execute(
        "UPDATE aih_requests SET secretaria_status=?, secretaria_comment=?, numero_autorizacao=? WHERE id=?",
        (status, comment, numero_aih or None, aih_id),
    )
    db.execute(
        """
        INSERT INTO secretaria_authorizations (
            aih_id, patient_id, status, comment, numero_aih, data_emissao,
            attachment_original_name, attachment_stored_name, approved_by, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?)
        """,
        (
            aih_id,
            current["patient_id"],
            status,
            comment,
            numero_aih or None,
            data_emissao,
            attachment_original,
            attachment_stored,
            current_user()["id"],
            iso_now(),
        ),
    )
    log_audit(
        "update",
        "secretaria_authorization",
        aih_id,
        old_data={
            "secretaria_status": current["secretaria_status"],
            "secretaria_comment": current["secretaria_comment"],
            "numero_autorizacao": current["numero_autorizacao"],
        },
        new_data={"secretaria_status": status, "secretaria_comment": comment, "numero_autorizacao": numero_aih or None},
        patient_id=current["patient_id"],
    )
    maybe_finalize_aih_pdf(aih_id, db)
    db.commit()
    flash("Decisão da secretaria registrada com auditoria.", "success")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/aih/<int:aih_id>/print", methods=["GET"])
@login_required
def print_aih(aih_id):
    db = get_db()
    row = db.execute(
        """
        SELECT a.*, p.nome_paciente, p.prontuario, p.cpf, p.cns, p.data_nascimento, p.sexo, p.raca_cor,
               p.etnia, p.telefone1, p.telefone2, p.nome_mae, p.responsavel, p.endereco,
               p.municipio, p.ibge, p.uf, p.cep,
               (SELECT aa.signature_stored_name FROM aih_authorizations aa WHERE aa.aih_id = a.id) AS autorizador_assinatura_stored_name
        FROM aih_requests a
        JOIN patients p ON p.id = a.patient_id
        WHERE a.id=?
        """,
        (aih_id,),
    ).fetchone()

    if not row:
        flash("AIH não encontrada.", "danger")
        return redirect(url_for("dashboard"))

    final_pdf = (row["final_pdf_stored_name"] or "").strip()
    if final_pdf and (UPLOAD_DIR / final_pdf).exists():
        return send_from_directory(UPLOAD_DIR, final_pdf, mimetype="application/pdf", as_attachment=False, download_name=final_pdf)

    try:
        pdf_buffer = gerar_pdf_aih(dict(row))
    except ModuleNotFoundError:
        flash("Dependências de PDF ausentes. Instale reportlab e pypdf para imprimir AIH.", "danger")
        return redirect(url_for("patient_detail", patient_id=row["patient_id"]))
    except FileNotFoundError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("patient_detail", patient_id=row["patient_id"]))

    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=False,
        download_name=f"aih_{aih_id}.pdf",
    )


@app.route("/anesthetic-form/new/<int:patient_id>", methods=["POST"])
@role_required("anestesista")
def create_anesthetic_form(patient_id):
    db = get_db()
    patient = db.execute("SELECT data_nascimento, sexo FROM patients WHERE id=?", (patient_id,)).fetchone()
    if not patient:
        flash("Paciente não encontrado.", "danger")
        return redirect(url_for("dashboard"))

    signature = db.execute(
        "SELECT stored_name FROM anesthesist_signatures WHERE anesthesist_user_id=?",
        (current_user()["id"],),
    ).fetchone()
    signature_name = signature["stored_name"] if signature else None

    apa_file = request.files.get("apa_attachment")
    attachment_original = None
    attachment_stored = None
    if apa_file and apa_file.filename:
        attachment_original = apa_file.filename
        attachment_stored = f"apa_{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(attachment_original)}"
        apa_file.save(UPLOAD_DIR / attachment_stored)
    medicacoes = request.form.getlist("medicacoes")
    planejamento = request.form.getlist("planejamento_anestesico")

    revisao_sistemas = {}
    for grupo in REVISAO_SISTEMAS_OPCOES:
        revisao_sistemas[grupo] = request.form.getlist(f"rev_{grupo}")
        revisao_sistemas[f"{grupo}_detalhe"] = request.form.get(f"rev_{grupo}_detalhe", "")
    revisao_sistemas["observacoes"] = request.form.get("avaliacao_clinica_observacoes", "")

    via_aerea = {}
    for campo in VIA_AEREA_OPCOES:
        via_aerea[campo] = request.form.get(campo, "")
    via_aerea["observacoes"] = request.form.get("avaliacao_via_aerea_observacoes", "")

    db.execute(
        """
        INSERT INTO anesthetic_forms (
            patient_id, created_by, data_avaliacao, profissional_nome, crm, idade, sexo, peso, altura, imc, pa, fc, spo2, temp,
            fr, dor, cirurgia_procedimento, diagnostico_principal, medicacao_em_uso, medicacoes, medicacoes_outros,
            historico_nausea, alergias, historico_familiar, historico_familiar_tipo, jejum_liquido_horas,
            jejum_leite_materno_horas, jejum_leite_formula_horas, jejum_refeicao_leve_horas, jejum_refeicao_solida_horas,
            cirurgias_previas, transplante_renal, exames_laboratoriais, avaliacao_clinica, avaliacao_via_aerea,
            avaliacao_especialidade, exame_fisico, avaliacao_asa, conduta, liberado_cirurgia,
            planejamento_anestesico, recomendacoes, assinatura_data_hora, attachment_original_name, attachment_stored_name,
            assinatura_stored_name, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            patient_id,
            current_user()["id"],
            date.today().isoformat(),
            request.form.get("profissional_nome"),
            request.form.get("crm"),
            request.form.get("idade") or str(calc_age(patient["data_nascimento"])),
            request.form.get("sexo") or patient["sexo"],
            request.form.get("peso"),
            request.form.get("altura"),
            request.form.get("imc"),
            request.form.get("pa"),
            request.form.get("fc"),
            request.form.get("spo2"),
            request.form.get("temp"),
            request.form.get("fr"),
            request.form.get("dor"),
            request.form.get("cirurgia_procedimento"),
            request.form.get("diagnostico_principal"),
            request.form.get("medicacao_em_uso"),
            json.dumps(medicacoes, ensure_ascii=False),
            request.form.get("medicacoes_outros"),
            request.form.get("historico_nausea"),
            request.form.get("alergias"),
            request.form.get("historico_familiar"),
            request.form.get("historico_familiar_tipo"),
            request.form.get("jejum_liquido_horas"),
            request.form.get("jejum_leite_materno_horas"),
            request.form.get("jejum_leite_formula_horas"),
            request.form.get("jejum_refeicao_leve_horas"),
            request.form.get("jejum_refeicao_solida_horas"),
            request.form.get("cirurgias_previas"),
            request.form.get("transplante_renal"),
            request.form.get("exames_laboratoriais"),
            json.dumps(revisao_sistemas, ensure_ascii=False),
            json.dumps(via_aerea, ensure_ascii=False),
            request.form.get("avaliacao_especialidade"),
            request.form.get("exame_fisico"),
            request.form.get("avaliacao_asa"),
            request.form.get("conduta"),
            request.form.get("liberado_cirurgia"),
            json.dumps(planejamento, ensure_ascii=False),
            request.form.get("recomendacoes"),
            request.form.get("assinatura_data_hora") or iso_now(),
            attachment_original,
            attachment_stored,
            signature_name,
            iso_now(),
        ),
    )
    form_id = db.execute("SELECT last_insert_rowid() id").fetchone()["id"]
    log_audit("create", "anesthetic_form", form_id, old_data=None, new_data={"created_by": current_user()["id"]}, patient_id=patient_id)
    db.commit()
    flash("Ficha anestésica (APA) registrada.", "success")
    return redirect(url_for("patient_detail", patient_id=patient_id))

@app.route("/anestesista/apa-pendentes")
@role_required("anestesista")
def anestesista_pending_apa():
    db = get_db()
    pending = db.execute(
        """
        SELECT p.id AS patient_id, p.nome_paciente, p.prontuario,
               a.id AS aih_id, a.data_solicitacao, a.especialidade
        FROM aih_requests a
        JOIN patients p ON p.id = a.patient_id
        WHERE a.id = (
            SELECT ax.id FROM aih_requests ax
            WHERE ax.patient_id = a.patient_id
            ORDER BY ax.id DESC LIMIT 1
        )
          AND UPPER(COALESCE(a.apa, 'NAO')) = 'SIM'
          AND (SELECT COUNT(*) FROM anesthetic_forms af WHERE af.patient_id = a.patient_id) = 0
        ORDER BY a.id DESC
        """
    ).fetchall()
    return render_template("anestesista_pending_apa.html", pending_apas=pending)


@app.route("/autorizador/aih-pendentes")
@role_required("autorizador")
def autorizador_pending_aih():
    db = get_db()
    pending = db.execute(
        """
        SELECT a.id AS aih_id, a.patient_id, a.data_solicitacao, a.especialidade, a.diagnostico,
               p.nome_paciente, p.prontuario
        FROM aih_requests a
        JOIN patients p ON p.id = a.patient_id
        LEFT JOIN aih_authorizations aa ON aa.aih_id = a.id
        WHERE aa.id IS NULL
        ORDER BY a.id DESC
        """
    ).fetchall()
    return render_template("autorizador_pending_aih.html", pending_aihs=pending)


@app.route("/autorizador/aih/<int:aih_id>/aprovar", methods=["POST"])
@role_required("autorizador")
def autorizador_approve_aih(aih_id):
    db = get_db()

    row = db.execute("SELECT a.id, a.patient_id FROM aih_requests a WHERE a.id=?", (aih_id,)).fetchone()
    if not row:
        flash("AIH não encontrada.", "danger")
        return redirect(url_for("autorizador_pending_aih"))

    existing = db.execute("SELECT id FROM aih_authorizations WHERE aih_id=?", (aih_id,)).fetchone()
    if existing:
        flash("Esta AIH já foi assinada pelo autorizador.", "info")
        return redirect(url_for("autorizador_pending_aih"))

    signature = db.execute(
        "SELECT original_name, stored_name FROM authorizer_signatures WHERE authorizer_user_id=?",
        (current_user()["id"],),
    ).fetchone()
    if not signature:
        flash("Sem assinatura cadastrada para este autorizador. Solicite ao administrador.", "danger")
        return redirect(url_for("autorizador_pending_aih"))

    db.execute(
        """
        INSERT INTO aih_authorizations (aih_id, patient_id, authorized_by, signature_stored_name, signature_original_name, authorized_at)
        VALUES (?,?,?,?,?,?)
        """,
         (aih_id, row["patient_id"], current_user()["id"], signature["stored_name"], signature["original_name"], iso_now()),
    )
    db.execute("UPDATE aih_requests SET data_autorizacao=? WHERE id=?", (iso_now(), aih_id))
    log_audit(
        "authorize",
        "aih_request",
        aih_id,
        old_data={"data_autorizacao": None},
        new_data={"data_autorizacao": iso_now(), "authorized_by": current_user()["id"]},
        patient_id=row["patient_id"],
    )
    maybe_finalize_aih_pdf(aih_id, db)
    db.commit()
    flash("AIH aprovada e assinada pelo autorizador.", "success")
    return redirect(url_for("autorizador_pending_aih"))


@app.route("/schedule/new/<int:patient_id>", methods=["POST"])
@role_required("agendamento")
def update_schedule(patient_id):
    db = get_db()
    status = request.form["status"]
    if status not in STATUS_OPTIONS:
        flash("Status inválido.", "danger")
        return redirect(url_for("patient_detail", patient_id=patient_id))
    before = db.execute("SELECT status, comentario FROM scheduling_updates WHERE patient_id=? ORDER BY id DESC LIMIT 1", (patient_id,)).fetchone()
    db.execute(
        "INSERT INTO scheduling_updates (patient_id, updated_by, status, comentario, created_at) VALUES (?,?,?,?,?)",
        (patient_id, current_user()["id"], status, request.form.get("comentario", ""), iso_now()),
    )
    log_audit(
        "update",
        "scheduling_status",
        patient_id,
        old_data=dict(before) if before else {},
        new_data={"status": status, "comentario": request.form.get("comentario", "")},
        patient_id=patient_id,
    )
    db.commit()
    flash("Status de agendamento atualizado.", "success")
    return redirect(url_for("patient_detail", patient_id=patient_id))


@app.route("/schedule/financial/<int:patient_id>", methods=["POST"])
@role_required("agendamento")
def update_schedule_financial(patient_id):
    if current_user()["role"] != "agendamento":
        flash("Somente o perfil de agendamento pode preencher este bloco.", "danger")
        return redirect(url_for("patient_detail", patient_id=patient_id))

    files = [f for f in request.files.getlist("financial_files") if f and f.filename]
    required_values = [
        "honorarios_medicos",
        "diaria_enfermaria",
        "diaria_uti",
        "insumo_farmacia",
        "valor_opme_empresa_1",
        "valor_opme_empresa_2",
        "valor_opme_empresa_3",
        "monitorizacao",
    ]
    missing = [f for f in required_values if not (request.form.get(f) or "").strip()]
    if not files:
        missing.append("anexo")

    if missing:
        flash("Preencha todos os valores financeiros e anexe o arquivo obrigatório.", "danger")
        return redirect(url_for("patient_detail", patient_id=patient_id))

    original = files[0].filename
    stored = ""

    values = {
        "honorarios_medicos": format_brl_value(request.form.get("honorarios_medicos")),
        "diaria_enfermaria": format_brl_value(request.form.get("diaria_enfermaria")),
        "diaria_uti": format_brl_value(request.form.get("diaria_uti")),
        "insumo_farmacia": format_brl_value(request.form.get("insumo_farmacia")),
        "valor_opme_empresa_1": format_brl_value(request.form.get("valor_opme_empresa_1")),
        "valor_opme_empresa_2": format_brl_value(request.form.get("valor_opme_empresa_2")),
        "valor_opme_empresa_3": format_brl_value(request.form.get("valor_opme_empresa_3")),
        "monitorizacao": format_brl_value(request.form.get("monitorizacao")),
    }

    db = get_db()
    db.execute(
        """
        INSERT INTO scheduling_financials (
            patient_id, updated_by, honorarios_medicos, diaria_enfermaria, diaria_uti,
            insumo_farmacia, valor_opme_empresa_1, valor_opme_empresa_2, valor_opme_empresa_3,
            monitorizacao, original_name, stored_name, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            patient_id,
            current_user()["id"],
            values["honorarios_medicos"],
            values["diaria_enfermaria"],
            values["diaria_uti"],
            values["insumo_farmacia"],
            values["valor_opme_empresa_1"],
            values["valor_opme_empresa_2"],
            values["valor_opme_empresa_3"],
            values["monitorizacao"],
            original,
            stored,
            iso_now(),
        ),
    )

    financial_id = db.execute("SELECT last_insert_rowid() id").fetchone()["id"]
    for index, file in enumerate(files):
        original_name = file.filename
        stored_name = f"{datetime.now(ZoneInfo('America/Sao_Paulo')).timestamp()}_{secure_filename(original_name)}"
        file.save(UPLOAD_DIR / stored_name)
        if index == 0:
            stored = stored_name
        db.execute(
            """
            INSERT INTO scheduling_financial_attachments (financial_id, patient_id, original_name, stored_name, created_at)
            VALUES (?,?,?,?,?)
            """,
            (financial_id, patient_id, original_name, stored_name, iso_now()),
        )

    db.execute(
        "UPDATE scheduling_financials SET stored_name=? WHERE id=?",
        (stored, financial_id),
    )

    db.commit()
    flash("Bloco financeiro do agendamento salvo.", "success")
    return redirect(url_for("patient_detail", patient_id=patient_id))


@app.route("/attachment/<filename>")
@login_required
def attachment(filename):
    return send_from_directory(UPLOAD_DIR, filename)


if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)
