"""SF eight-stage, evidence-driven network assessment workflow.

The UI only exposes bounded, auditable checks. Network operations require an
explicit authorisation assertion and a target/network inside the saved scope.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sf_desktop.advisories import (
    AdvisoryLookupError,
    fetch_kev_catalog,
    lookup_exact_cpe,
    validate_exact_cpe23,
)
from sf_desktop.execution import CommandExecutor, ExecutionResult
from sf_desktop.local_audit import collect_local_snapshot, collect_neighbor_snapshot
from sf_desktop.nmap_xml import NmapImportError, parse_nmap_xml
from sf_desktop.reporting import ReportError, generate_session_report
from sf_desktop.service_playbooks import build_service_playbooks
from sf_desktop.scope_guard import MAX_SCOPE_ADDRESSES, ScopePolicy, validate_scope_entry
from sf_desktop.storage import SFStore, StoreError


APP_STYLE = """
QMainWindow, QWidget {
    background: #0b1220;
    color: #e5edf7;
    font-family: "Noto Sans Arabic", "Noto Sans", "DejaVu Sans", sans-serif;
    font-size: 13px;
}
QFrame#Sidebar { background: #101a2b; border-left: 1px solid #26364d; }
QFrame#TopBar, QFrame#Hero {
    background: #111d2e; border: 1px solid #26364d; border-radius: 13px;
}
QFrame#Hero { background: #102b35; border: 1px solid #23616a; }
QLabel#BrandMark { color: #65d6c5; font-size: 29px; font-weight: 900; letter-spacing: 2px; }
QLabel#BrandCaption, QLabel#Muted { color: #91a4bd; }
QLabel#PageTitle { font-size: 23px; font-weight: 800; color: #f4f8fc; }
QLabel#SectionTitle { font-size: 16px; font-weight: 700; color: #edf4fb; }
QLabel#StatusPill {
    background: #173b43; color: #8ee4d5; border: 1px solid #286c70;
    border-radius: 10px; padding: 6px 10px; font-weight: 700;
}
QPushButton {
    color: #e5edf7; background: #19283c; border: 1px solid #30445e;
    padding: 9px 13px; border-radius: 8px;
}
QPushButton:hover { background: #243a54; }
QPushButton:disabled { color: #607086; background: #172131; border-color: #26364d; }
QPushButton#ActionButton { background: #176b69; color: #ffffff; border: 0; font-weight: 700; }
QPushButton#ActionButton:hover { background: #21817d; }
QPushButton#NavButton {
    text-align: right; padding: 10px 12px; color: #aebdd0;
    background: transparent; border: 1px solid transparent; font-weight: 600;
}
QPushButton#NavButton:checked {
    background: #173b43; color: #8ee4d5; border: 1px solid #286c70;
}
QLineEdit, QComboBox {
    background: #101a2b; color: #e5edf7; border: 1px solid #30445e;
    border-radius: 8px; padding: 8px;
}
QTableWidget {
    background: #101a2b; alternate-background-color: #142238;
    gridline-color: #26364d; border: 1px solid #26364d; border-radius: 8px;
}
QHeaderView::section {
    background: #18273b; color: #b9c9dc; border: 0; padding: 9px; font-weight: 700;
}
QCheckBox { color: #dce7f3; spacing: 8px; }
"""


STEPS = (
    ("01", "تحليل بيئة الشبكة", "فهم الواجهات والمسارات والبوابة وDNS قبل اختيار نطاق الفحص."),
    ("02", "النطاق وسياسة التقييم", "تسجيل التفويض وحدود الأهداف وملف الفحص قبل أي اتصال شبكي."),
    ("03", "اكتشاف الأصول", "جمع الأصول بطرق سلبية أو باكتشاف محدود داخل النطاق المعتمد."),
    ("04", "اختيار الأهداف", "اختيار الأصول التي ستدخل فحص الخدمات وتثبيت قرار الاختيار."),
    ("05", "المنافذ والخدمات", "فحص TCP محدود وتحديد الخدمة مع حفظ XML والخرج الفعلي."),
    ("06", "التحقق من الخدمات", "إجراء تحقق بروتوكولي أولي للخدمات المرصودة فقط."),
    ("07", "المخاطر والمعالجة", "تفسير الأدلة وتحديد ما يستحق المراجعة وخطوات المعالجة والتحقق."),
    ("08", "التقرير وضمان الجودة", "إنشاء تقرير HTML شامل وفحص اكتمال الأدلة وسجل التنفيذ."),
)


def _label(value: str, name: str = "") -> QLabel:
    widget = QLabel(value)
    widget.setWordWrap(True)
    if name:
        widget.setObjectName(name)
    return widget


def _page() -> tuple[QWidget, QVBoxLayout]:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(4, 4, 4, 4)
    layout.setSpacing(13)
    return widget, layout


def _table(headers: list[str], *, max_height: int | None = None, multi: bool = False) -> QTableWidget:
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.setAlternatingRowColors(True)
    widget.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    widget.setWordWrap(True)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(
        QAbstractItemView.SelectionMode.ExtendedSelection
        if multi else QAbstractItemView.SelectionMode.SingleSelection
    )
    widget.horizontalHeader().setStretchLastSection(True)
    if max_height:
        widget.setMaximumHeight(max_height)
    return widget


def _cell(table: QTableWidget, row: int, values: tuple[object, ...]) -> None:
    table.insertRow(row)
    for column, value in enumerate(values):
        table.setItem(row, column, QTableWidgetItem(str(value if value is not None else "—")))


class MainWindow(QMainWindow):
    """Eight-stage SF assessment workflow with persistent scope and execution evidence."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SF | منصة التقييم الأمني")
        self.setMinimumSize(1100, 720)
        self.resize(1380, 880)

        try:
            self.store: SFStore | None = SFStore()
            self._storage_error: str | None = None
        except (OSError, StoreError) as exc:
            self.store = None
            self._storage_error = str(exc)

        self.session_id: str | None = None
        self.current_step = 0
        self.scope_values: list[str] = []
        self.selected_targets: list[str] = []
        self.report_path: str | None = None
        self._load_latest_open_session()
        self._build_ui()
        self._refresh_all()
        self._go_step(0)

    # ---- Window and stage construction ---------------------------------

    def _build_ui(self) -> None:
        root_widget = QWidget()
        root = QHBoxLayout(root_widget)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(246)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(15, 22, 15, 18)
        side.setSpacing(7)
        side.addWidget(_label("SF", "BrandMark"))
        side.addWidget(_label("منصة التقييم الأمني", "BrandCaption"))
        side.addSpacing(18)

        self.nav_buttons: list[QPushButton] = []
        for index, (number, title, _detail) in enumerate(STEPS):
            button = QPushButton(f"{number}  {title}")
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda checked=False, i=index: self._go_step(i))
            self.nav_buttons.append(button)
            side.addWidget(button)
        side.addStretch(1)
        side.addWidget(_label("ثماني مراحل مترابطة", "BrandCaption"))
        side.addWidget(_label("كل نتيجة مرتبطة بمصدرها", "BrandCaption"))

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(22, 18, 22, 18)
        content_layout.setSpacing(13)

        top = QFrame()
        top.setObjectName("TopBar")
        top_layout = QHBoxLayout(top)
        top_layout.setContentsMargins(17, 11, 17, 11)
        title_box = QVBoxLayout()
        self.page_title = _label(STEPS[0][1], "PageTitle")
        self.page_detail = _label(STEPS[0][2], "Muted")
        title_box.addWidget(self.page_title)
        title_box.addWidget(self.page_detail)
        top_layout.addLayout(title_box)
        top_layout.addStretch(1)
        self.progress_label = _label("الخطوة 1 من 8", "StatusPill")
        top_layout.addWidget(self.progress_label)
        content_layout.addWidget(top)

        self.stack = QStackedWidget()
        builders = (
            self._build_environment_step,
            self._build_scope_step,
            self._build_discovery_step,
            self._build_targets_step,
            self._build_services_step,
            self._build_verification_step,
            self._build_remediation_step,
            self._build_report_quality_step,
        )
        for builder in builders:
            self.stack.addWidget(builder())
        content_layout.addWidget(self.stack, 1)

        footer = QHBoxLayout()
        self.previous_button = QPushButton("السابق")
        self.previous_button.clicked.connect(lambda: self._go_step(self.current_step - 1))
        footer.addWidget(self.previous_button)
        footer.addStretch(1)
        self.next_button = QPushButton("التالي")
        self.next_button.setObjectName("ActionButton")
        self.next_button.clicked.connect(self._next_step)
        footer.addWidget(self.next_button)
        content_layout.addLayout(footer)

        root.addWidget(sidebar)
        root.addWidget(content, 1)
        self.setCentralWidget(root_widget)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.setStyleSheet(APP_STYLE)

    def _build_environment_step(self) -> QWidget:
        page, layout = _page()
        hero = QFrame()
        hero.setObjectName("Hero")
        box = QVBoxLayout(hero)
        box.setContentsMargins(20, 18, 20, 18)
        box.addWidget(_label("المرحلة الأولى: اعرف بيئة الاتصال قبل التقييم", "SectionTitle"))
        box.addWidget(_label(
            "يجمع SF معلومات الجهاز والواجهات والعناوين وجدول التوجيه وDNS ومقابس الاستماع. "
            "التسمية التي تختارها أدناه مدخل بشري، ولا تستبدل الحقائق التي يجمعها النظام.",
            "Muted",
        ))
        layout.addWidget(hero)

        row = QHBoxLayout()
        row.addWidget(_label("وصف البيئة من المستخدم", "SectionTitle"))
        self.network_profile = QComboBox()
        self.network_profile.addItems([
            "غير محدد",
            "شبكة منزلية",
            "شبكة مؤسسة أو شركة",
            "شبكة ضيوف",
            "نقطة اتصال هاتف",
            "مزود إنترنت لاسلكي",
            "شبكة عامة أو بوابة دخول",
            "أخرى",
        ])
        row.addWidget(self.network_profile, 1)
        layout.addLayout(row)

        self.start_button = QPushButton("بدء جلسة جديدة / تحديث لقطة البيئة")
        self.start_button.setObjectName("ActionButton")
        self.start_button.clicked.connect(self._start_or_refresh_assessment)
        layout.addWidget(self.start_button)
        self.session_summary = _label("لم تبدأ جلسة بعد.", "SectionTitle")
        layout.addWidget(self.session_summary)
        self.environment_summary = _label(
            "ستظهر هنا الحقائق التي جُمعت من الجهاز، مع فصل المدخل البشري عن المعلومة المرصودة.",
            "Muted",
        )
        layout.addWidget(self.environment_summary)
        self.environment_status = _label("", "Muted")
        layout.addWidget(self.environment_status)
        layout.addStretch(1)
        return page

    def _build_scope_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("ثبّت النطاق وسياسة التقييم قبل أي اكتشاف نشط", "SectionTitle"))
        layout.addWidget(_label(
            "أدخل عنوان IP خاصاً أو شبكة CIDR محلية محدودة. يرفض SF أسماء المضيفين والعناوين العامة "
            "والنطاقات الواسعة. تأكيد التفويض شرط تشغيلي وليس دليلاً مستقلاً على الملكية.",
            "Muted",
        ))
        self.authorization_checkbox = QCheckBox(
            "أؤكد أن لدي ملكية أو تفويضاً صريحاً من مالك كل عنوان سأضيفه إلى النطاق."
        )
        layout.addWidget(self.authorization_checkbox)
        row = QHBoxLayout()
        self.scope_input = QLineEdit()
        self.scope_input.setPlaceholderText("مثال: 192.168.8.0/24 أو 192.168.8.1")
        row.addWidget(self.scope_input, 1)
        self.scope_add_button = QPushButton("إضافة إلى النطاق")
        self.scope_add_button.setObjectName("ActionButton")
        self.scope_add_button.clicked.connect(self._add_scope_entry)
        row.addWidget(self.scope_add_button)
        layout.addLayout(row)

        policy_row = QHBoxLayout()
        policy_row.addWidget(_label("ملف الفحص", "SectionTitle"))
        self.impact_profile = QComboBox()
        self.impact_profile.addItem("محافظ — أهم 20 منفذاً لكل هدف", "quick")
        self.impact_profile.addItem("قياسي — أهم 100 منفذ لكل هدف", "standard")
        policy_row.addWidget(self.impact_profile, 1)
        layout.addLayout(policy_row)
        layout.addWidget(_label(
            "الفحص النشط المتاح حالياً هو TCP connect مع تعريف خدمة خفيف ومعدل محدود. "
            "لا يتضمن استغلالاً أو تخمين كلمات مرور أو UDP أو فحصاً شاملاً لكل المنافذ.",
            "Muted",
        ))
        self.scope_table = _table(["النطاق المعتمد", "الصيغة", "الحالة"])
        layout.addWidget(self.scope_table, 1)
        self.scope_status = _label("لم يُعتمد نطاق بعد.", "Muted")
        layout.addWidget(self.scope_status)
        return page

    def _build_discovery_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("اكتشاف الأصول داخل النطاق فقط", "SectionTitle"))
        layout.addWidget(_label(
            "ابدأ بقراءة ذاكرة ARP/NDP المحلية؛ وقد تكون ناقصة أو قديمة. "
            "يمكنك بعد تثبيت النطاق والتفويض تشغيل اكتشاف مضيفين محدود داخل شبكة مختارة.",
            "Muted",
        ))
        self.neighbor_button = QPushButton("قراءة ذاكرة الجوار المحلية (سلبي)")
        self.neighbor_button.setObjectName("ActionButton")
        self.neighbor_button.clicked.connect(self._read_neighbor_cache)
        layout.addWidget(self.neighbor_button)
        self.neighbor_status = _label("لم تتم قراءة ذاكرة الجوار بعد.", "Muted")
        layout.addWidget(self.neighbor_status)

        row = QHBoxLayout()
        row.addWidget(_label("شبكة داخل النطاق", "SectionTitle"))
        self.discovery_network_combo = QComboBox()
        row.addWidget(self.discovery_network_combo, 1)
        layout.addLayout(row)
        self.discovery_button = QPushButton("اكتشاف المضيفين داخل الشبكة المحددة")
        self.discovery_button.clicked.connect(self._run_host_discovery)
        layout.addWidget(self.discovery_button)

        self.discovery_table = _table(
            ["عنوان IP", "اسم المضيف", "MAC", "المصنّع", "الحالة", "مصدر الرصد"], max_height=390
        )
        layout.addWidget(self.discovery_table, 1)
        self.discovery_status = _label("لم يبدأ اكتشاف الأصول بعد.", "Muted")
        layout.addWidget(self.discovery_status)
        return page

    def _build_targets_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("اختيار الأهداف وبناء ملفات الأصول", "SectionTitle"))
        layout.addWidget(_label(
            "حدد فقط الأجهزة التي تريد تقييمها. الأصول من الجهاز المحلي الحالي مستبعدة من قائمة أهداف الشبكة. "
            "لا يتحول عنوان في الذاكرة المحلية إلى هدف قبل أن يقع داخل النطاق المعتمد.",
            "Muted",
        ))
        self.targets_table = _table(
            ["اختيار", "IP", "اسم المضيف", "MAC", "المصنّع", "الحالة", "مصدر الدليل"],
            multi=True,
        )
        layout.addWidget(self.targets_table, 1)
        row = QHBoxLayout()
        self.select_targets_button = QPushButton("اعتماد الصفوف المحددة كأهداف")
        self.select_targets_button.setObjectName("ActionButton")
        self.select_targets_button.clicked.connect(self._save_selected_targets)
        row.addWidget(self.select_targets_button)
        self.targets_status = _label("لم تُعتمد أهداف بعد.", "Muted")
        layout.addLayout(row)
        layout.addWidget(self.targets_status)
        return page

    def _build_services_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("اكتشاف المنافذ والخدمات", "SectionTitle"))
        layout.addWidget(_label(
            "يفحص SF الهدف المختار فقط باستخدام TCP connect وملف منافذ محدود. "
            "يعرض المنافذ المفتوحة والمغلقة والمفلترة كما أعادها الفحص، مع المنتج والإصدار عندما يقدمهما الخادم.",
            "Muted",
        ))
        row = QHBoxLayout()
        row.addWidget(_label("الهدف المعتمد", "SectionTitle"))
        self.scan_target_combo = QComboBox()
        row.addWidget(self.scan_target_combo, 1)
        row.addWidget(_label("الملف", "SectionTitle"))
        self.scan_profile_combo = QComboBox()
        self.scan_profile_combo.addItem("محافظ (20)", "quick")
        self.scan_profile_combo.addItem("قياسي (100)", "standard")
        row.addWidget(self.scan_profile_combo)
        layout.addLayout(row)
        self.scan_services_button = QPushButton("فحص خدمات TCP للهدف المحدد")
        self.scan_services_button.setObjectName("ActionButton")
        self.scan_services_button.clicked.connect(self._run_service_scan)
        layout.addWidget(self.scan_services_button)
        self.scan_services_table = _table(
            ["الهدف", "البروتوكول", "المنفذ", "الحالة", "الخدمة", "المنتج", "الإصدار", "CPE", "آخر رصد CPE", "المصدر"],
            max_height=390,
        )
        layout.addWidget(self.scan_services_table, 1)
        self.scan_services_status = _label(
            "لا تُستنتج ثغرة من رقم منفذ أو اسم خدمة وحده.", "Muted"
        )
        layout.addWidget(self.scan_services_status)
        return page

    def _build_verification_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("التحقق البروتوكولي للخدمات المرصودة", "SectionTitle"))
        layout.addWidget(_label(
            "يدعم SF حالياً HTTP/HTTPS HEAD، وقراءة Banner لـSSH وFTP وSMTP، واستعلام DNS واحداً عبر TCP. "
            "لا يرسل بيانات اعتماد أو أوامر بروتوكولية ذات أثر، ولا يتبع تحويلات HTTP، ويبقى التحقق من شهادة HTTPS مفعّلاً. "
            "تُنفذ عملية واحدة للخدمة التي تختارها بعد التحقق من النطاق والمسار.",
            "Muted",
        ))
        row = QHBoxLayout()
        row.addWidget(_label("الخدمة المفتوحة", "SectionTitle"))
        self.verify_service_combo = QComboBox()
        row.addWidget(self.verify_service_combo, 1)
        layout.addLayout(row)
        self.verify_http_button = QPushButton("تنفيذ التحقق البروتوكولي المحدد")
        self.verify_http_button.setObjectName("ActionButton")
        self.verify_http_button.clicked.connect(self._run_protocol_verification)
        layout.addWidget(self.verify_http_button)
        self.verification_table = _table(
            ["الهدف", "التحقق", "رمز الخروج", "التفسير", "الخطوة التالية"], max_height=360
        )
        layout.addWidget(self.verification_table, 1)
        self.verification_status = _label(
            "لا يُصنّف رد HTTP وحده على أنه ثغرة أو دليل على سلامة التطبيق.", "Muted"
        )
        layout.addWidget(self.verification_status)

        layout.addWidget(_label("خطط التحقق الخاصة بالخدمات المرصودة", "SectionTitle"))
        layout.addWidget(_label(
            "هذه أوامر مقترحة مبنية على اسم الخدمة المرصود ومسار الشبكة المسجل. "
            "لا تُنفّذ تلقائياً؛ انسخ الأمر بعد مراجعة أثره ومتطلباته وحالات فشله في التقرير.",
            "Muted",
        ))
        self.service_playbook_table = _table(
            ["الهدف / الخدمة", "طريقة التحقق", "الأمر المقترح", "النجاح المتوقع", "الحالة"],
            max_height=260,
        )
        layout.addWidget(self.service_playbook_table)
        playbook_actions = QHBoxLayout()
        self.copy_service_playbook_button = QPushButton("نسخ الأمر المقترح المحدد")
        self.copy_service_playbook_button.setEnabled(False)
        self.copy_service_playbook_button.clicked.connect(self._copy_service_playbook_command)
        playbook_actions.addWidget(self.copy_service_playbook_button)
        playbook_actions.addStretch(1)
        layout.addLayout(playbook_actions)
        self.service_playbook_status = _label(
            "لا توجد خطط تحقق بعد؛ نفّذ فحص الخدمات أولاً.", "Muted"
        )
        layout.addWidget(self.service_playbook_status)
        self.service_playbook_table.itemSelectionChanged.connect(
            self._update_service_playbook_copy_state
        )
        return page

    def _build_remediation_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("تفسير الأدلة وخطة المعالجة", "SectionTitle"))
        layout.addWidget(_label(
            "تفصل هذه المرحلة بين ملاحظة فنية وبين finding مؤكدة. "
            "مؤشرات HTTP والترويسات تُعرض كملاحظات تحتاج إلى سياق؛ لا تُعطى CVE أو درجة خطورة دون مطابقة موثوقة.",
            "Muted",
        ))
        self.analyze_evidence_button = QPushButton("حلّل مخرجات الخدمات المسجلة")
        self.analyze_evidence_button.setObjectName("ActionButton")
        self.analyze_evidence_button.clicked.connect(self._analyze_session_evidence)
        layout.addWidget(self.analyze_evidence_button)

        layout.addWidget(_label("مطابقة المنتج والإصدار مع مراجع الثغرات", "SectionTitle"))
        layout.addWidget(_label(
            "يستعلم SF عن CPE 2.3 كامل مأخوذ من نتيجة Nmap لخدمة مصرح بها. "
            "يُرسل CPE وحده إلى NVD؛ لا تُرسل عناوين IP أو أسماء الأجهزة أو بيانات الجلسة. "
            "تُعرض النتائج كمرشحات تتطلب مراجعة شروط الانطباق، وليست إثباتاً تلقائياً أن الأصل متأثر.",
            "Muted",
        ))
        advisory_row = QHBoxLayout()
        self.advisory_cpe_combo = QComboBox()
        self.advisory_cpe_combo.setMinimumWidth(420)
        advisory_row.addWidget(self.advisory_cpe_combo, 1)
        self.advisory_lookup_button = QPushButton("مطابقة CPE مع NVD وCISA KEV")
        self.advisory_lookup_button.setObjectName("ActionButton")
        self.advisory_lookup_button.clicked.connect(self._lookup_selected_cpe_advisories)
        advisory_row.addWidget(self.advisory_lookup_button)
        layout.addLayout(advisory_row)
        self.advisory_force_checkbox = QCheckBox("تجاوز الذاكرة المحلية وتحديث النتائج من المراجع")
        layout.addWidget(self.advisory_force_checkbox)
        self.advisory_table = _table(
            ["CVE", "CVSS المرجعي", "CISA KEV", "حالة المراجعة", "وصف مختصر"],
            max_height=260,
        )
        layout.addWidget(self.advisory_table)
        self.advisory_status = _label(
            "لم تُجر مطابقة CPE بعد. الخدمة التي لا تقدم CPE 2.3 كاملاً لن تُطابق تقريبياً.",
            "Muted",
        )
        layout.addWidget(self.advisory_status)

        self.remediation_table = _table(
            ["الأصل / الخدمة", "الملاحظة", "ما تعنيه", "الإجراء المقترح", "التحقق بعد المعالجة"],
            max_height=420,
        )
        layout.addWidget(self.remediation_table, 1)
        self.remediation_status = _label(
            "لم تُسند درجات خطورة تلقائية إلى المنافذ؛ لا يوجد تحقق CVE مؤتمت في هذه النسخة.", "Muted"
        )
        layout.addWidget(self.remediation_status)
        return page

    def _build_report_quality_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("التقرير وضمان الجودة", "SectionTitle"))
        layout.addWidget(_label(
            "ينشئ SF ملف HTML واحداً للجلسة. يحتوي التقرير على الحقائق والنطاق والأصول والخدمات "
            "وسجل الأوامر الفعلية ومخرجاتها وتفسيرها والخطوات التالية وخطة المعالجة وحدود التغطية.",
            "Muted",
        ))
        row = QHBoxLayout()
        self.report_button = QPushButton("إنشاء / تحديث تقرير HTML")
        self.report_button.setObjectName("ActionButton")
        self.report_button.clicked.connect(self._generate_report)
        row.addWidget(self.report_button)
        self.quality_button = QPushButton("تنفيذ فحوص الجودة")
        self.quality_button.clicked.connect(self._run_quality_review)
        row.addWidget(self.quality_button)
        layout.addLayout(row)
        self.report_status = _label("لم يُنشأ التقرير بعد.", "SectionTitle")
        layout.addWidget(self.report_status)
        self.report_path_label = _label("", "Muted")
        layout.addWidget(self.report_path_label)
        self.quality_table = _table(["فحص الجودة", "الحالة", "التفاصيل"])
        layout.addWidget(self.quality_table, 1)
        self.quality_summary = _label("لم تُنفّذ مراجعة الجودة بعد.", "Muted")
        layout.addWidget(self.quality_summary)
        return page

    # ---- Session and execution helpers ---------------------------------

    def _load_latest_open_session(self) -> None:
        if not self.store:
            return
        try:
            sessions = self.store.list_sessions(limit=1)
            if sessions and sessions[0]["status"] == "open":
                self.session_id = sessions[0]["id"]
                self._load_scope_values()
                self._load_selected_targets()
        except (StoreError, OSError):
            return

    def _active_session(self) -> dict | None:
        if not self.store or not self.session_id:
            return None
        try:
            return self.store.get_session(self.session_id)
        except (StoreError, OSError):
            return None

    def _require_session(self) -> bool:
        session = self._active_session()
        if session is None or session["status"] != "open":
            QMessageBox.information(
                self, "ابدأ التقييم أولاً",
                "انتقل إلى المرحلة الأولى وابدأ جلسة قبل تنفيذ هذه العملية.",
            )
            return False
        return True

    def _require_authorized_scope(self) -> bool:
        if not self._require_session():
            return False
        if not self.authorization_checkbox.isChecked():
            QMessageBox.warning(
                self, "تأكيد التفويض مطلوب",
                "أكد وجود ملكية أو تفويض صريح في المرحلة الثانية قبل أي اكتشاف أو فحص نشط.",
            )
            return False
        if not self.scope_values:
            QMessageBox.warning(
                self, "النطاق غير محدد",
                "أضف نطاقاً صالحاً ومعتمداً في المرحلة الثانية قبل متابعة الاكتشاف.",
            )
            return False
        return True

    def _scope_policy(self) -> ScopePolicy:
        return ScopePolicy.from_values(self.scope_values)

    def _executor(self) -> CommandExecutor:
        if not self.store or not self.session_id:
            raise StoreError("لا توجد جلسة مفتوحة.")
        return CommandExecutor(
            self.store,
            self.session_id,
            scope=self._scope_policy(),
            authorization_confirmed=self.authorization_checkbox.isChecked(),
        )

    def _recorded_local_command(self, program: str, arguments) -> str:
        if not self.store or not self.session_id:
            raise StoreError("لا توجد جلسة مفتوحة لتسجيل تنفيذ الأمر")
        check_ids = {
            ("ip", ("-j", "address", "show")): "network.interfaces",
            ("ip", ("-j", "route", "show", "table", "main")): "network.routes",
            ("ip", ("-j", "neigh", "show")): "network.neighbors",
            ("ss", ("-H", "-lntu")): "network.listeners",
        }
        check_id = check_ids.get((program, tuple(arguments)))
        if not check_id:
            raise ValueError("الأمر غير موجود في قائمة SF المحلية المسموحة")
        result = CommandExecutor(self.store, self.session_id).run_local(check_id)
        if result.status != "success":
            raise RuntimeError(f"{result.interpretation}\\n{result.stderr}".strip())
        return result.stdout

    def _evidence_exists(self, source: str, title: str) -> bool:
        if not self.store or not self.session_id:
            return False
        try:
            return any(
                item["source"] == source and item["title"] == title
                for item in self.store.list_evidence(self.session_id)
            )
        except (StoreError, OSError):
            return False

    def _session_evidence(self) -> list[dict]:
        if not self.store or not self.session_id:
            return []
        try:
            return self.store.list_evidence(self.session_id)
        except (StoreError, OSError):
            return []

    def _add_evidence_once(
        self, *, source: str, category: str, title: str, detail: str,
        confidence: float, payload: dict,
    ) -> None:
        if self._evidence_exists(source, title):
            return
        self.store.add_evidence(
            self.session_id,
            source=source,
            category=category,
            title=title,
            detail=detail,
            confidence=confidence,
            payload=payload,
        )

    # ---- Stage 1: environment ------------------------------------------

    def _start_or_refresh_assessment(self) -> None:
        if self.store is None:
            QMessageBox.warning(
                self, "التخزين غير متاح",
                self._storage_error or "تعذر فتح قاعدة بيانات SF.",
            )
            return
        try:
            session = self._active_session()
            if session is None or session["status"] != "open":
                stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")
                session = self.store.create_session(f"تقييم SF {stamp}")
                self.session_id = session["id"]
            snapshot = collect_local_snapshot(self._recorded_local_command)
            digest = hashlib.sha256(snapshot.fingerprint_json().encode("utf-8")).hexdigest()
            result = self.store.import_inventory(
                self.session_id,
                source_name="قراءة محلية لجهاز Kali",
                source_type="local-readonly",
                sha256=digest,
                assets=[dict(item) for item in snapshot.assets],
                services=[dict(item) for item in snapshot.services],
                authorization_confirmed=False,
            )
            profile = self.network_profile.currentText()
            interface_text = "، ".join(
                (
                    f"{item['name']} ({item['state']})"
                    + (
                        " [" + "، ".join(
                            detail.get("network") or detail.get("address", "عنوان غير معروف")
                            for detail in item.get("address_details", [])
                        ) + "]"
                        if item.get("address_details") else ""
                    )
                )
                for item in snapshot.interfaces
            ) or "لا توجد واجهات في نتيجة الجمع"
            self._add_evidence_once(
                source="workflow",
                category="configuration",
                title=f"وصف بيئة الشبكة الذي أدخله المستخدم: {profile}",
                detail=(
                    f"الوصف الذي اختاره المستخدم: {profile} (مدخل بشري، وليس تصنيفاً آلياً).\n"
                    f"الجهاز: {snapshot.hostname}.\n"
                    f"الواجهات: {interface_text}.\n"
                    f"الواجهة الافتراضية: {snapshot.default_interface or 'غير معروفة'}.\n"
                    f"البوابة المرصودة: {snapshot.default_gateway or 'غير متاحة'}.\n"
                    f"DNS: {'، '.join(snapshot.dns_servers) or 'غير متاح'}.\n"
                    "لا يستنتج SF بوابة من نمط العنوان ولا يقرر أن الشبكة آمنة لمجرد أنها خاصة."
                ),
                confidence=1.0,
                payload={
                    "user_selected_label": profile,
                    "provenance": "user-input-plus-local-observation",
                    "verification_status": "user-label-separated-from-facts",
                    "hostname": snapshot.hostname,
                    "interfaces": list(snapshot.interfaces),
                    "default_gateway": snapshot.default_gateway,
                    "default_interface": snapshot.default_interface,
                    "dns_servers": list(snapshot.dns_servers),
                    "warnings": list(snapshot.warnings),
                },
            )
            self.session_summary.setText(
                f"الجلسة: {session['name']} · {self.session_id}"
            )
            self.environment_summary.setText("\\n".join((
                f"الجهاز: {snapshot.hostname}",
                f"الواجهات: {interface_text}",
                f"البوابة المرصودة: {snapshot.default_gateway or 'غير متاحة'}",
                f"الواجهة المستخدمة للمسار الافتراضي: {snapshot.default_interface or 'غير معروفة'}",
                f"DNS: {'، '.join(snapshot.dns_servers) or 'غير متاح'}",
                f"العناوين المحلية: {len(snapshot.assets)} · مقابس الاستماع المحلية: {len(snapshot.services)}",
            )))
            self.environment_status.setText(
                "حُفظت لقطة البيئة. "
                + ("لم تتغير عن السابقة." if result["duplicate"] else "سُجلت كل قراءات الأوامر في دفتر التنفيذ.")
                + ((" تحذيرات: " + " ".join(snapshot.warnings)) if snapshot.warnings else "")
            )
            self._refresh_all()
        except (OSError, RuntimeError, ValueError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر جمع بيئة الشبكة", str(exc))

    # ---- Stage 2: scope and policy -------------------------------------

    def _load_scope_values(self) -> None:
        self.scope_values = []
        if not self.store or not self.session_id:
            return
        authorisation_recorded = False
        for item in self._session_evidence():
            if item["source"] == "user-approved-scope":
                payload = item.get("payload") or {}
                value = payload.get("scope")
                if isinstance(value, str) and value not in self.scope_values:
                    self.scope_values.append(value)
                authorisation_recorded = authorisation_recorded or payload.get("authorization_confirmed") is True
        if hasattr(self, "authorization_checkbox"):
            self.authorization_checkbox.setChecked(authorisation_recorded)

    def _add_scope_entry(self) -> None:
        if not self._require_session():
            return
        if not self.authorization_checkbox.isChecked():
            self.scope_status.setText("أكد التفويض قبل حفظ أي نطاق.")
            return
        check = validate_scope_entry(self.scope_input.text().strip())
        if not check.allowed or not check.normalized:
            self.scope_status.setText("رُفض النطاق: " + check.reason)
            return
        requested = ipaddress.ip_network(check.normalized, strict=True)
        existing = [ipaddress.ip_network(value, strict=True) for value in self.scope_values]
        if any(
            requested.version == network.version and requested.overlaps(network)
            for network in existing
        ):
            self.scope_status.setText("هذا النطاق يتداخل مع نطاق معتمد سابقاً.")
            return
        total = sum(network.num_addresses for network in existing)
        if total + requested.num_addresses > MAX_SCOPE_ADDRESSES:
            self.scope_status.setText(
                f"مجموع العناوين يتجاوز حد SF ({MAX_SCOPE_ADDRESSES})."
            )
            return
        try:
            self.store.add_evidence(
                self.session_id,
                source="user-approved-scope",
                category="asset",
                title=f"نطاق تقييم معتمد: {check.normalized}",
                detail=(
                    f"أضاف المستخدم {check.normalized} وأكد ملكيته أو وجود تفويض صريح. "
                    "تأكيد المستخدم مسجل للمراجعة ولا يمثل إثباتاً مستقلاً للملكية."
                ),
                confidence=1.0,
                payload={
                    "scope": check.normalized,
                    "authorization_confirmed": True,
                    "authorization_basis": "user-attestation",
                    "verification_status": "user-attested",
                    "impact_profile": self.impact_profile.currentData(),
                },
            )
            self.scope_values.append(check.normalized)
            self.scope_input.clear()
            self._refresh_scope_view()
            self._refresh_discovery_networks()
        except (ValueError, StoreError, OSError) as exc:
            QMessageBox.warning(self, "تعذر حفظ النطاق", str(exc))

    def _refresh_scope_view(self) -> None:
        if not hasattr(self, "scope_table"):
            return
        self.scope_table.setRowCount(0)
        for value in self.scope_values:
            check = validate_scope_entry(value)
            _cell(
                self.scope_table,
                self.scope_table.rowCount(),
                (value, "CIDR" if "/" in value else "IP", "معتمد" if check.allowed else "مرفوض"),
            )
        if hasattr(self, "scope_status"):
            self.scope_status.setText(f"النطاقات المحفوظة: {len(self.scope_values)}")

    # ---- Stage 3: discovery --------------------------------------------

    def _refresh_discovery_networks(self) -> None:
        if not hasattr(self, "discovery_network_combo"):
            return
        current = self.discovery_network_combo.currentData()
        self.discovery_network_combo.clear()
        for value in self.scope_values:
            network = ipaddress.ip_network(value, strict=True)
            if network.num_addresses == 1:
                continue
            self.discovery_network_combo.addItem(value, value)
        if current:
            index = self.discovery_network_combo.findData(current)
            if index >= 0:
                self.discovery_network_combo.setCurrentIndex(index)

    def _read_neighbor_cache(self) -> None:
        if not self._require_authorized_scope():
            return
        try:
            snapshot = collect_neighbor_snapshot(self._recorded_local_command)
            devices = [dict(item) for item in snapshot.devices]
            saved_note = (
                f"أعاد جدول الجوار المحلي {len(devices)} سجلاً وقت الجمع. "
                "هذه الذاكرة قد تكون ناقصة أو قديمة ولا تمثل جرداً كاملاً."
            )
            if devices:
                payload = json.dumps(
                    devices, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
                digest = hashlib.sha256(payload).hexdigest()
                imported = self.store.import_inventory(
                    self.session_id,
                    source_name="ذاكرة ARP/NDP المحلية",
                    source_type="neighbor-readonly",
                    sha256=digest,
                    assets=devices,
                    services=[],
                    authorization_confirmed=True,
                )
                saved_note += (
                    " تم حفظ الأصول ومصدرها."
                    if not imported["duplicate"] else " هذه اللقطة محفوظة مسبقاً."
                )
            if snapshot.warnings:
                saved_note += " " + " ".join(snapshot.warnings)
            self._add_evidence_once(
                source="discovery",
                category="asset",
                title="قراءة ذاكرة ARP/NDP المحلية",
                detail=saved_note,
                confidence=0.8 if devices else 0.3,
                payload={
                    "method": "passive-neighbor-cache",
                    "device_count": len(devices),
                    "warnings": list(snapshot.warnings),
                    "verification_status": "passive-observation",
                },
            )
            self.neighbor_status.setText(
                f"قراءة سلبية فقط: {len(devices)} سجلاً. لا تُرسل هذه الخطوة أي حزم اكتشاف."
            )
            self._refresh_discovery_view()
            self._refresh_targets_view()
        except (OSError, RuntimeError, ValueError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر قراءة ذاكرة الجوار", str(exc))

    def _run_host_discovery(self) -> None:
        if not self._require_authorized_scope():
            return
        network = self.discovery_network_combo.currentData()
        if not network:
            self.discovery_status.setText("أضف شبكة CIDR أكبر من عنوان واحد إلى النطاق.")
            return
        try:
            result = self._executor().run_host_discovery(str(network))
            if result.status != "success":
                self.discovery_status.setText(
                    f"{result.interpretation}\\n{result.stderr}".strip()
                )
                self._refresh_execution_dependent_views()
                return
            parsed = parse_nmap_xml(
                result.stdout.encode("utf-8"),
                source_name=f"Nmap host discovery {network}",
                scope=self._scope_policy(),
                allow_empty_assets=True,
            )
            imported = None
            if parsed.assets:
                imported = self.store.import_inventory(
                    self.session_id,
                    source_name=f"Nmap host discovery {network}",
                    source_type="authorized-scan",
                    sha256=parsed.sha256,
                    assets=parsed.asset_dicts(),
                    services=parsed.service_dicts(),
                    skipped_host_count=parsed.skipped_host_count,
                    authorization_confirmed=True,
                )
            self._add_evidence_once(
                source="discovery",
                category="asset",
                title=f"اكتشاف مضيفين داخل {network}",
                detail=(
                    f"اكتمل أمر اكتشاف المضيفين؛ أُعيد {len(parsed.assets)} عنواناً ضمن النطاق "
                    f"واستُبعد {parsed.skipped_host_count} سجل مضيف. "
                    "إذا كان العدد صفراً فهذه نتيجة غير حاسمة، لا تثبت غياب الأجهزة؛ "
                    "وقد تمنع السياسات الشبكية الاكتشاف."
                ),
                confidence=0.8 if parsed.assets else 0.3,
                payload={
                    "method": "bounded-nmap-host-discovery",
                    "network": network,
                    "asset_count": len(parsed.assets),
                    "skipped_host_count": parsed.skipped_host_count,
                    "warnings": list(parsed.warnings),
                    "verification_status": (
                        "observed-with-bounded-method"
                        if parsed.assets else "completed-zero-hosts-inconclusive"
                    ),
                },
            )
            if imported is None:
                import_status = "لم تُرصد أجهزة مستجيبة بهذه الطريقة؛ لا يعني ذلك خلو الشبكة."
            else:
                import_status = (
                    "السجل مكرر." if imported["duplicate"] else "تم حفظ النتائج ومصدرها."
                )
            self.discovery_status.setText(
                f"الأجهزة التي أعادت استجابة: {len(parsed.assets)}. {import_status}"
            )
            self._refresh_all()
        except (NmapImportError, OSError, RuntimeError, ValueError, StoreError) as exc:
            self.discovery_status.setText(
                f"اكتمل أو تعثر التنفيذ، لكن لم تُعتمد نتيجة الاكتشاف: {exc}"
            )
            self._refresh_execution_dependent_views()

    def _refresh_discovery_view(self) -> None:
        if not hasattr(self, "discovery_table") or not self.store or not self.session_id:
            return
        self.discovery_table.setRowCount(0)
        networks = [ipaddress.ip_network(value, strict=True) for value in self.scope_values]
        try:
            assets = self.store.list_assets(self.session_id)
        except (StoreError, OSError):
            return
        for asset in assets:
            source_type = asset.get("source_type")
            if source_type not in {"neighbor-readonly", "authorized-scan"}:
                continue
            try:
                address = ipaddress.ip_address(asset["ip"])
            except ValueError:
                continue
            if not any(
                address.version == network.version and address in network
                for network in networks
            ):
                continue
            source = "Nmap" if source_type == "authorized-scan" else "ذاكرة الجوار"
            _cell(
                self.discovery_table,
                self.discovery_table.rowCount(),
                (
                    asset.get("ip"), asset.get("hostname"), asset.get("mac"),
                    asset.get("vendor"), asset.get("state"), source,
                ),
            )

    # ---- Stage 4: target selection -------------------------------------

    def _load_selected_targets(self) -> None:
        self.selected_targets = []
        for item in self._session_evidence():
            if item.get("source") == "selected-targets":
                values = (item.get("payload") or {}).get("targets")
                if isinstance(values, list):
                    self.selected_targets = [
                        value for value in values if isinstance(value, str)
                    ]

    def _refresh_targets_view(self) -> None:
        if not hasattr(self, "targets_table") or not self.store or not self.session_id:
            return
        self.targets_table.setRowCount(0)
        networks = [ipaddress.ip_network(value, strict=True) for value in self.scope_values]
        try:
            assets = self.store.list_assets(self.session_id)
        except (StoreError, OSError):
            return
        for asset in assets:
            if asset.get("source_type") == "local-readonly":
                continue
            try:
                address = ipaddress.ip_address(asset["ip"])
            except ValueError:
                continue
            if not any(address.version == net.version and address in net for net in networks):
                continue
            source = {
                "neighbor-readonly": "ذاكرة الجوار (سلبي)",
                "authorized-scan": "اكتشاف Nmap",
                "file": "ملف نتائج محفوظ",
            }.get(asset.get("source_type"), asset.get("source_name") or "غير معروف")
            row = self.targets_table.rowCount()
            _cell(
                self.targets_table,
                row,
                (
                    "تحديد",
                    asset.get("ip"), asset.get("hostname"), asset.get("mac"),
                    asset.get("vendor"), asset.get("state"), source,
                ),
            )
            choice = QTableWidgetItem()
            choice.setFlags(
                choice.flags()
                | Qt.ItemFlag.ItemIsUserCheckable
                | Qt.ItemFlag.ItemIsEnabled
                | Qt.ItemFlag.ItemIsSelectable
            )
            choice.setCheckState(
                Qt.CheckState.Checked
                if asset["ip"] in self.selected_targets
                else Qt.CheckState.Unchecked
            )
            self.targets_table.setItem(row, 0, choice)
        self.targets_status.setText(
            f"الأصول المتاحة ضمن النطاق: {self.targets_table.rowCount()} · "
            f"الأهداف المعتمدة: {len(self.selected_targets)}"
        )

    def _save_selected_targets(self) -> None:
        if not self._require_authorized_scope():
            return
        targets = []
        policy = self._scope_policy()
        for row in range(self.targets_table.rowCount()):
            choice = self.targets_table.item(row, 0)
            item = self.targets_table.item(row, 1)
            if (
                choice is None
                or choice.checkState() != Qt.CheckState.Checked
                or item is None
            ):
                continue
            target = item.text()
            check = policy.authorize_target(target)
            if check.allowed and CommandExecutor._is_active_private_unicast(target):
                targets.append(target)
        targets = sorted(set(targets), key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))
        if not targets:
            self.targets_status.setText("حدد هدفاً واحداً على الأقل من الأصول التي تقع داخل النطاق.")
            return
        self.store.add_evidence(
            self.session_id,
            source="selected-targets",
            category="asset",
            title=f"الأهداف المختارة ({len(targets)}) — {datetime.now().astimezone().isoformat(timespec='seconds')}",
            detail=(
                "اختار المستخدم الأهداف التالية من سجل الأصول المكتشفة، "
                "ثم أعاد SF التحقق من أن كل عنوان يقع داخل النطاق وسياسة العناوين النشطة."
            ),
            confidence=1.0,
            payload={
                "targets": targets,
                "scope": list(self.scope_values),
                "verification_status": "user-selected-and-scope-validated",
            },
        )
        self.selected_targets = targets
        self._refresh_targets_view()
        self._refresh_scan_controls()
        self.targets_status.setText(f"تم اعتماد {len(targets)} هدفاً: {', '.join(targets)}")

    # ---- Stage 5: services and ports -----------------------------------

    def _refresh_scan_controls(self) -> None:
        if not hasattr(self, "scan_target_combo"):
            return
        current = self.scan_target_combo.currentData()
        self.scan_target_combo.clear()
        for target in self.selected_targets:
            self.scan_target_combo.addItem(target, target)
        if current:
            index = self.scan_target_combo.findData(current)
            if index >= 0:
                self.scan_target_combo.setCurrentIndex(index)

    def _run_service_scan(self) -> None:
        if not self._require_authorized_scope():
            return
        target = self.scan_target_combo.currentData()
        if not target or target not in self.selected_targets:
            self.scan_services_status.setText("اختر هدفاً معتمداً في المرحلة الرابعة.")
            return
        try:
            result = self._executor().run_tcp_service_scan(
                str(target), profile=str(self.scan_profile_combo.currentData())
            )
            if result.status != "success":
                self.scan_services_status.setText(
                    f"{result.interpretation}\\n{result.stderr}".strip()
                )
                self._refresh_execution_dependent_views()
                return
            parsed = parse_nmap_xml(
                result.stdout.encode("utf-8"),
                source_name=f"Nmap TCP services {target}",
                scope=self._scope_policy(),
            )
            imported = self.store.import_inventory(
                self.session_id,
                source_name=f"Nmap TCP services {target}",
                source_type="authorized-scan",
                sha256=parsed.sha256,
                assets=parsed.asset_dicts(),
                services=parsed.service_dicts(),
                skipped_host_count=parsed.skipped_host_count,
                authorization_confirmed=True,
            )
            self._add_evidence_once(
                source="service-scan",
                category="service",
                title=f"نتيجة فحص خدمات TCP للهدف {target} ({self.scan_profile_combo.currentData()})",
                detail=(
                    f"سُجل XML الناتج من فحص TCP connect المحدود للهدف {target}. "
                    f"عدد الخدمات التي أعادها الملف: {len(parsed.services)}. "
                    "تغطية المنافذ محدودة بملف الفحص ولا تعني اكتمال كل المنافذ."
                ),
                confidence=0.9,
                payload={
                    "target": target,
                    "method": "tcp-connect-light-service-identification",
                    "profile": self.scan_profile_combo.currentData(),
                    "top_ports": 20 if self.scan_profile_combo.currentData() == "quick" else 100,
                    "service_count": len(parsed.services),
                    "skipped_host_count": parsed.skipped_host_count,
                    "verification_status": "observed-by-bounded-profile",
                },
            )
            self.scan_services_status.setText(
                f"خدمات في XML: {len(parsed.services)} · "
                + ("النتيجة مكررة." if imported["duplicate"] else "تم حفظ المصدر والنتيجة.")
            )
            self._refresh_services_view()
            self._refresh_verification_controls()
        except (NmapImportError, OSError, RuntimeError, ValueError, StoreError) as exc:
            self.scan_services_status.setText(
                f"تعذر اعتماد نتيجة الفحص: {exc}. راجع سجل التنفيذ في التقرير."
            )
            self._refresh_execution_dependent_views()

    def _refresh_services_view(self) -> None:
        if not hasattr(self, "scan_services_table") or not self.store or not self.session_id:
            return
        self.scan_services_table.setRowCount(0)
        try:
            services = self.store.list_services(self.session_id)
        except (StoreError, OSError):
            return
        for item in services:
            if item.get("source_type") != "authorized-scan":
                continue
            if item["ip"] not in self.selected_targets:
                continue
            _cell(
                self.scan_services_table,
                self.scan_services_table.rowCount(),
                (
                    item["ip"], str(item["protocol"]).upper(), item["port"], item["state"],
                    item.get("name"), item.get("product"), item.get("version"),
                    "، ".join(item.get("cpes") or []) or "غير متاح",
                    item.get("cpe_last_seen") or "—",
                    item.get("source_name"),
                ),
            )
        self._refresh_advisory_view()

    # ---- Stage 6: protocol verification --------------------------------

    def _refresh_verification_controls(self) -> None:
        if not hasattr(self, "verify_service_combo") or not self.store or not self.session_id:
            return
        current = self.verify_service_combo.currentData()
        self.verify_service_combo.clear()
        try:
            services = self.store.list_services(self.session_id)
        except (StoreError, OSError):
            return
        for service in services:
            if (
                service.get("source_type") == "authorized-scan"
                and service.get("protocol") == "tcp"
                and service.get("state") == "open"
                and service.get("ip") in self.selected_targets
            ):
                service_name = str(service.get("name") or "unknown").strip().lower()
                data = (service["ip"], int(service["port"]), service_name)
                self.verify_service_combo.addItem(
                    f"{service['ip']} · TCP/{service['port']} · {service_name}",
                    data,
                )
        if current:
            index = self.verify_service_combo.findData(current)
            if index >= 0:
                self.verify_service_combo.setCurrentIndex(index)
        self._refresh_service_playbook_view()

    def _refresh_service_playbook_view(self) -> None:
        if (
            not hasattr(self, "service_playbook_table")
            or not self.store or not self.session_id
        ):
            return
        self.service_playbook_table.setRowCount(0)
        try:
            services = self.store.list_services(self.session_id)
            runs = self.store.list_command_runs(self.session_id)
            plans = build_service_playbooks(services, runs)
        except (StoreError, OSError, ValueError) as exc:
            self.service_playbook_status.setText(f"تعذر بناء خطط التحقق: {exc}")
            return

        labels = {
            "recommended": "مقترح — غير منفذ",
            "blocked-context": "محجوب: بيانات المسار ناقصة",
            "unsupported": "لا توجد خطة مخصصة",
            "executed-success": "نُفّذ: نجاح العملية",
            "executed-failed": "نُفّذ: فشل",
            "executed-timeout": "نُفّذ: انتهت المهلة",
            "execution-incomplete": "سجل غير مكتمل",
        }
        for plan in plans:
            row = self.service_playbook_table.rowCount()
            self.service_playbook_table.insertRow(row)
            command = plan.get("display_command") or "لا يوجد أمر معتمد لهذه الخدمة"
            expected = (
                plan.get("expected_success") or ["لا توجد نتيجة متوقعة؛ لا يوجد فحص مدعوم."]
            )[0]
            values = (
                f"{plan['target']} · {plan['service']} · TCP/{plan['port']}",
                plan.get("method", ""),
                command,
                expected,
                labels.get(plan.get("status"), "حالة غير معروفة"),
            )
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 2:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        plan.get("command") if not plan.get("executed") else None,
                    )
                    item.setData(Qt.ItemDataRole.UserRole + 1, bool(plan.get("executed")))
                    item.setToolTip(
                        "هذا الأمر هو الأمر الفعلي المسجل في دفتر التنفيذ."
                        if plan.get("executed")
                        else "هذا أمر مقترح ولم يُنفّذ؛ نسخه لا يعني تشغيله."
                    )
                self.service_playbook_table.setItem(row, col, item)
        if plans:
            supported = sum(1 for item in plans if item.get("command"))
            self.service_playbook_status.setText(
                f"خطط خاصة بالخدمات المرصودة: {len(plans)} · "
                f"أوامر قابلة للنسخ بعد المراجعة: {supported} · "
                "لم يُنفّذ أي أمر من هذه القائمة."
            )
        else:
            self.service_playbook_status.setText(
                "لا توجد خدمات TCP مفتوحة من فحص مصرح لبناء خطط تحقق لها."
            )
        self._update_service_playbook_copy_state()

    def _update_service_playbook_copy_state(self) -> None:
        if not hasattr(self, "copy_service_playbook_button"):
            return
        row = self.service_playbook_table.currentRow()
        item = self.service_playbook_table.item(row, 2) if row >= 0 else None
        command = item.data(Qt.ItemDataRole.UserRole) if item else None
        already_executed = bool(item.data(Qt.ItemDataRole.UserRole + 1)) if item else False
        self.copy_service_playbook_button.setEnabled(bool(command) and not already_executed)

    def _copy_service_playbook_command(self) -> None:
        row = self.service_playbook_table.currentRow()
        item = self.service_playbook_table.item(row, 2) if row >= 0 else None
        command = item.data(Qt.ItemDataRole.UserRole) if item else None
        already_executed = bool(item.data(Qt.ItemDataRole.UserRole + 1)) if item else False
        if already_executed:
            self.service_playbook_status.setText(
                "سبق تنفيذ هذا الفحص؛ راجع سجل التنفيذ بدلاً من تكراره."
            )
            return
        if not isinstance(command, str) or not command:
            self.service_playbook_status.setText(
                "لا يوجد أمر قابل للنسخ لهذا الصف؛ الخدمة غير مدعومة أو بيانات المسار ناقصة."
            )
            return
        QApplication.clipboard().setText(command)
        self.service_playbook_status.setText(
            "نُسخ الأمر المقترح إلى الحافظة. لم يتم تنفيذه؛ راجع متطلباته ومخرجاته المتوقعة أولاً."
        )

    def _run_protocol_verification(self) -> None:
        if not self._require_authorized_scope():
            return
        selected = self.verify_service_combo.currentData()
        if not selected:
            self.verification_status.setText("لا توجد خدمة TCP مفتوحة مرصودة ومختارة للتحقق.")
            return
        target, port, service_name = selected
        try:
            if service_name in {"http", "http-alt", "http-proxy", "https", "ssl/http"}:
                scheme = "https" if service_name in {"https", "ssl/http"} else "http"
                result = self._executor().run_http_head_check(
                    str(target), int(port), scheme=scheme
                )
            elif service_name in {"ssh", "ftp", "smtp", "domain", "dns"}:
                kind = "dns" if service_name in {"domain", "dns"} else service_name
                result = self._executor().run_service_metadata_check(
                    str(target), int(port), service_kind=kind
                )
            else:
                self.verification_status.setText(
                    f"لا يوجد تحقق بروتوكولي معتمد للخدمة '{service_name}'. "
                    "لا يستخدم SF أمراً عاماً اعتماداً على رقم المنفذ."
                )
                return
            self._refresh_verification_view()
            self.verification_status.setText(
                f"{result.status}: {result.interpretation}\\n"
                f"الخطوة التالية: {result.next_step}"
            )
        except (OSError, RuntimeError, ValueError, PermissionError, StoreError) as exc:
            self.verification_status.setText(f"رفض أو تعذر التحقق: {exc}")
        self._refresh_execution_dependent_views()


    def _refresh_verification_view(self) -> None:
        if not hasattr(self, "verification_table") or not self.store or not self.session_id:
            return
        self.verification_table.setRowCount(0)
        for run in self.store.list_command_runs(self.session_id):
            if run["check_id"] not in {
                "service.http-head", "service.https-head",
                "service.ssh-banner", "service.ftp-banner",
                "service.smtp-banner", "service.dns-query",
            }:
                continue
            _cell(
                self.verification_table,
                self.verification_table.rowCount(),
                (
                    run.get("target"), run.get("check_id"),
                    run.get("return_code"), run.get("interpretation"),
                    run.get("next_step"),
                ),
            )

    # ---- Stage 7: evidence interpretation and remediation --------------

    def _analyze_session_evidence(self) -> None:
        if not self._require_session():
            return
        self.remediation_table.setRowCount(0)
        observations: list[dict[str, str]] = []
        supported_checks = {
            "service.http-head", "service.https-head",
            "service.ssh-banner", "service.ftp-banner",
            "service.smtp-banner", "service.dns-query",
        }
        runs = self.store.list_command_runs(self.session_id)
        for run in runs:
            check_id = str(run.get("check_id") or "")
            if check_id not in supported_checks:
                continue

            target = run.get("target") or "غير محدد"
            if run.get("status") != "success":
                observations.append({
                    "asset": target,
                    "observation": f"فشل التحقق البروتوكولي ({run.get('status')})",
                    "meaning": run.get("interpretation") or "نتيجة غير مكتملة.",
                    "action": run.get("next_step") or "راجع stderr والمهلة والمسار ثم أعد التحقق بعد معالجة السبب.",
                    "verify": (
                        "بعد معالجة السبب التشغيلي، أعد نفس الفحص المحدود وتأكد من اكتمال العملية "
                        "وظهور استجابة قابلة للتفسير. لا تعتبر timeout نتيجة أمنية."
                    ),
                })
                continue

            output = str(run.get("stdout") or "")
            if check_id in {"service.http-head", "service.https-head"}:
                headers = {}
                for line in output.splitlines():
                    if ":" in line and not line.startswith("SF_"):
                        name, value = line.split(":", 1)
                        if name and all(ch.isalnum() or ch == "-" for ch in name):
                            headers[name.strip().lower()] = value.strip()
                scheme = "https" if check_id == "service.https-head" else "http"
                server = headers.get("server")
                status_marker = next(
                    (line.partition(":")[2].strip() for line in output.splitlines()
                     if line.startswith("SF_HTTP_STATUS:")),
                    "غير معروف",
                )
                observations.append({
                    "asset": target,
                    "observation": f"استجابة {scheme.upper()} برمز {status_marker}",
                    "meaning": (
                        "قراءة ترويسات فقط؛ رمز HTTP والترويسات لا تثبت وحدها وجود ثغرة."
                        + (f" الخادم أعلن عن Server: {server}." if server else " لم تظهر ترويسة Server.")
                    ),
                    "action": (
                        "طابق الترويسات مع متطلبات التطبيق وخط أساس المؤسسة. لا تعتبر غياب ترويسة واحدة "
                        "ثغرة مؤكدة ولا تكشف إصداراً حساساً دون تقدير أثره."
                    ),
                    "verify": (
                        "بعد أي تعديل معتمد، أعد طلب HEAD وتحقق من الترويسات ورمز الحالة "
                        "ومن استمرار التطبيق بالعمل كما ينبغي."
                    ),
                })
            elif check_id == "service.ssh-banner":
                banner = next(
                    (line.strip() for line in output.splitlines()
                     if line.strip().startswith(("SSH-2.0-", "SSH-1.99-"))),
                    None,
                )
                observations.append({
                    "asset": target,
                    "observation": f"تعريف SSH المرصود: {banner or 'لم يظهر Banner قابل للتحليل'}",
                    "meaning": (
                        "Banner تعريف أولي يرسله الخادم. لا يثبت وحده إصدار حزمة SSH المثبتة "
                        "ولا يثبت انطباق CVE."
                    ),
                    "action": (
                        "طابق التعريف مع مخزون الحزم أو وثائق المورّد من مصدر موثوق. "
                        "راجع سياسات الخوارزميات من إعداد الخدمة وخط الأساس المعتمد؛ لا تنفذ محاولة مصادقة."
                    ),
                    "verify": (
                        "بعد تعديل إعداد SSH من مالك النظام، أعد قراءة Banner وقارن النتيجة، "
                        "ثم تحقق من أن الوصول الإداري المصرح ما زال يعمل."
                    ),
                })
            elif check_id in {"service.ftp-banner", "service.smtp-banner"}:
                label = "FTP" if check_id == "service.ftp-banner" else "SMTP"
                banner = next((line.strip() for line in output.splitlines() if line.strip()), None)
                expected_greeting = bool(banner and banner.startswith("220"))
                observations.append({
                    "asset": target,
                    "observation": f"رسالة ترحيب {label}: {banner or 'لم تظهر رسالة ترحيب'}",
                    "meaning": (
                        f"استجاب المنفذ باتصال {label} أولي. رسالة 220 دليل على الترحيب بالبروتوكول فقط؛ "
                        "لا تعني السماح بالمصادقة ولا تثبت أمان النقل."
                        if expected_greeting else
                        f"لم تظهر رسالة ترحيب {label} بالشكل المتوقع؛ اتصال TCP المكتمل لا يثبت أن البروتوكول سليم."
                    ),
                    "action": (
                        "راجع مع مالك الخدمة الحاجة إلى البروتوكول وسياسة التشفير. في FTP راجع تعطيل "
                        "النقل غير المشفر أو اعتماد بديل مشفر مناسب؛ في SMTP راجع سياسة STARTTLS. "
                        "لا ترسل كلمات مرور أو رسائل اختبار."
                    ),
                    "verify": (
                        f"بعد تطبيق التغيير المعتمد، أعد قراءة رسالة {label} وتحقق من أن الخدمة تعرض "
                        "السياسة المقصودة دون إرسال بيانات اعتماد أو إجراء تغيير على الخادم."
                    ),
                })
            elif check_id == "service.dns-query":
                header = next(
                    (line for line in output.splitlines() if "status:" in line),
                    "",
                )
                dns_status = header.partition("status:")[2].split(",", 1)[0].strip() or "غير معروف"
                meanings = {
                    "NOERROR": "أعاد خادم DNS استجابة NOERROR؛ افحص ANSWER SECTION وسياسة الخدمة.",
                    "REFUSED": "رفض الخادم الاستعلام وفق سياسة الوصول؛ قد يكون ذلك متوقعاً لخادم سلطوي.",
                    "SERVFAIL": "تعذر إكمال الاستعلام؛ قد تكون المشكلة في إعداد الخادم أو مصدر upstream.",
                    "NXDOMAIN": "أفاد الخادم أن الاسم المطلوب غير موجود؛ هذه استجابة DNS وليست فشلاً في الاتصال.",
                }
                observations.append({
                    "asset": target,
                    "observation": f"نتيجة استعلام DNS عبر TCP: {dns_status}",
                    "meaning": meanings.get(
                        dns_status,
                        "استجاب الخادم بحالة DNS تحتاج إلى تفسير حسب وظيفته وسياسة مالكه.",
                    ),
                    "action": (
                        "قارن حالة الاستجابة مع وظيفة الخادم: المحلل العودي يختلف عن الخادم السلطوي. "
                        "راجع السجلات وإعدادات upstream عند SERVFAIL؛ ولا تعتبر REFUSED مشكلة إذا كانت السياسة تتطلبه."
                    ),
                    "verify": (
                        "بعد أي تعديل معتمد، أعد سؤال DNS نفسه مرة واحدة عبر TCP وقارن رمز الاستجابة "
                        "والجواب بالسياسة المطلوبة."
                    ),
                })

        for record in self._session_evidence():
            if record.get("source") != "nvd-cpe-correlation":
                continue
            payload = record.get("payload") or {}
            candidate = payload.get("candidate") or {}
            if not candidate:
                observations.append({
                    "asset": f"{payload.get('target', 'هدف غير محدد')}:{payload.get('port', '—')}",
                    "observation": "لم تُرجع NVD مرشحات CPE وقت الاستعلام",
                    "meaning": (
                        "عدم ظهور نتيجة في استعلام CPE واحد لا يثبت خلو المنتج من الثغرات. "
                        "قد لا يكون CPE موجوداً في قاعدة NVD أو قد لا تتوفر بيانات إصدار كافية."
                    ),
                    "action": (
                        "راجع مخزون المنتج/الإصدار من مصدر المالك أو SBOM، وتحقق من أن Nmap "
                        "قد أعاد CPE دقيقاً. لا تحول غياب النتائج إلى حكم أمان."
                    ),
                    "verify": (
                        "بعد تحديث مخزون المنتج أو بيانات CPE، أعد الاستعلام المرجعي وسجل وقت "
                        "المراجعة ومصدر البيانات الجديد."
                    ),
                })
                continue

            cve_id = str(candidate.get("cve_id") or "CVE غير محدد")
            cpe = str(payload.get("cpe") or candidate.get("cpe") or "CPE غير محدد")
            kev_status = candidate.get("kev_status", "unknown")
            kev_note = (
                "CISA KEV: مدرج في الكتالوج؛ مؤشر أولوية على مستوى CVE."
                if kev_status == "yes" else
                "CISA KEV: غير مدرج في اللقطة المستخدمة."
                if kev_status == "no" else
                "CISA KEV: غير معروف؛ لم يتوفر تحقق من الكتالوج."
            )
            configurations = candidate.get("configuration_matches") or []
            logic = sorted({
                " → ".join(str(part) for part in item.get("logic_path", []))
                for item in configurations if item.get("logic_path")
            })
            version_bounds = []
            for item in configurations[:20]:
                for key, label in (
                    ("version_start_including", "من"),
                    ("version_start_excluding", "بعد"),
                    ("version_end_including", "حتى"),
                    ("version_end_excluding", "قبل"),
                ):
                    if item.get(key):
                        version_bounds.append(f"{label} {item[key]}")
            observations.append({
                "asset": f"{payload.get('target', 'هدف غير محدد')}:{payload.get('port', '—')}",
                "observation": f"مرشح CPE: {cve_id}",
                "meaning": (
                    f"أعادت NVD هذا المعرف عند استعلام CPE {cpe}. "
                    f"{kev_note} النتيجة مرشح وليست إثباتاً أن الأصل متأثر؛ "
                    "تحتاج شروط configurations وإصدار الحزمة الفعلي والسياق إلى مراجعة."
                ),
                "action": (
                    "تحقق من المنتج والحزمة والإصدار/مراجعة البناء لدى مالك الأصل أو من SBOM/مصدر المورّد. "
                    "راجع شروط NVD المركبة ("
                    + (", ".join(logic) if logic else "منطق غير متوفر")
                    + ") وحدود الإصدارات ("
                    + ("، ".join(sorted(set(version_bounds))) if version_bounds else "غير محددة")
                    + "). طابقها مع نشرة المورّد وتحديثات التوزيعة/backport قبل اعتماد Finding. "
                    "إذا تأكد التأثر، خطط لتحديث أمني معتمد وفق نافذة التغيير؛ لا تنفذ استغلالاً للتحقق."
                ),
                "verify": (
                    "بعد التحديث، اجمع إصدار الحزمة/البناء من مصدر المالك أو مخزون البرامج، "
                    "ثم أعد فحص تعريف الخدمة وCPE. تحقق من أن الإصدار/البناء أصبح ضمن الإصدار المصحح "
                    "أو أن المورّد وثّق عدم الانطباق، وأعد مطابقة NVD."
                ),
            })

        if not observations:
            self.remediation_status.setText(
                "لا توجد ملاحظات بروتوكولية أو مرشحات مرجعية في الجلسة بعد."
            )
            return

        for item in observations:
            _cell(
                self.remediation_table,
                self.remediation_table.rowCount(),
                (item["asset"], item["observation"], item["meaning"], item["action"], item["verify"]),
            )
            title = f"ملاحظة تحقق: {item['asset']} — {item['observation']}"
            self._add_evidence_once(
                source="verification-review",
                category="note",
                title=title,
                detail=item["meaning"],
                confidence=0.8,
                payload={
                    "recommended_action": item["action"],
                    "post_remediation_verification": item["verify"],
                    "verification_status": "observation-not-confirmed-vulnerability",
                },
            )
        self.remediation_status.setText(
            f"تم تفسير {len(observations)} ملاحظة بروتوكولية أو مرشح مرجعي وربطها بخطوات مراجعة. "
            "مرشحات CPE لا تصبح Findings مؤكدة دون تحقق شروط المنتج والإصدار والإعداد."
        )

    # ---- Stage 8: report and quality -----------------------------------

    def _generate_report(self) -> None:
        if not self._require_session():
            return
        try:
            path = generate_session_report(self.store, self.session_id)
            self.report_path = str(path)
            self.report_status.setText("تم إنشاء التقرير أو تحديث ملف الجلسة نفسه.")
            self.report_path_label.setText(f"المسار: {path}")
        except (ReportError, OSError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر إنشاء التقرير", str(exc))

    def _run_quality_review(self) -> None:
        self.quality_table.setRowCount(0)
        session = self._active_session()
        evidence = self._session_evidence()
        assets = self.store.list_assets(self.session_id) if self.store and self.session_id else []
        services = self.store.list_services(self.session_id) if self.store and self.session_id else []
        imports = self.store.list_imports(self.session_id) if self.store and self.session_id else []
        runs = self.store.list_command_runs(self.session_id) if self.store and self.session_id else []
        checks: list[tuple[str, bool, str]] = []
        checks.append((
            "جلسة مفتوحة",
            bool(session and session["status"] == "open"),
            "الجلسة موجودة ومفتوحة." if session and session["status"] == "open" else "لا توجد جلسة مفتوحة.",
        ))
        checks.append((
            "لقطة بيئة الشبكة",
            any(item.get("source_type") == "local-readonly" for item in imports),
            "تم جمع بيانات الجهاز." if any(item.get("source_type") == "local-readonly" for item in imports) else "اجمع معلومات البيئة في المرحلة الأولى.",
        ))
        checks.append((
            "النطاق والتفويض",
            bool(self.scope_values and self.authorization_checkbox.isChecked()),
            "يوجد نطاق وتأكيد تفويض في الواجهة." if self.scope_values and self.authorization_checkbox.isChecked() else "أضف نطاقاً وأكد التفويض في المرحلة الثانية.",
        ))
        checks.append((
            "مصادر اكتشاف الأصول",
            any(item.get("source_type") in {"neighbor-readonly", "authorized-scan"} for item in imports),
            f"الأصول المسجلة: {len([a for a in assets if a.get('source_type') in {'neighbor-readonly','authorized-scan'}])}." if assets else "لم تُجمع أصول بعد؛ قد تكون ذاكرة الجوار فارغة.",
        ))
        checks.append((
            "اختيار الأهداف",
            any(item.get("source") == "selected-targets" for item in evidence),
            f"الأهداف المختارة: {len(self.selected_targets)}." if self.selected_targets else "لم تعتمد أهدافاً بعد.",
        ))
        checks.append((
            "فحص الخدمات",
            any(run.get("phase_id") == "p5" for run in runs),
            f"سجلات فحص الخدمات: {sum(1 for run in runs if run.get('phase_id') == 'p5')}." if any(run.get("phase_id") == "p5" for run in runs) else "لم ينفذ فحص خدمات بعد.",
        ))
        checks.append((
            "التحقق البروتوكولي",
            any(run.get("phase_id") == "p6" for run in runs),
            f"عمليات تحقق: {sum(1 for run in runs if run.get('phase_id') == 'p6')}." if any(run.get("phase_id") == "p6" for run in runs) else "لم ينفذ تحقق بروتوكولي بعد.",
        ))
        unfinished = [run for run in runs if run.get("status") == "running"]
        checks.append((
            "اكتمال دفتر التنفيذ",
            not unfinished,
            "كل الأوامر لها حالة نهائية." if not unfinished else f"توجد {len(unfinished)} سجلات لم تُنهَ؛ افحصها ولا تعتبرها نجاحاً.",
        ))
        report_ok = False
        report_detail = "أنشئ التقرير أولاً."
        try:
            from sf_desktop import environment
            report = environment.PROJECT_ROOT / "reports" / "output" / f"SF-{self.session_id}.html"
            if report.is_file() and not report.is_symlink():
                html_text = report.read_text(encoding="utf-8")
                report_ok = (
                    self.session_id in html_text
                    and "default-src 'none'" in html_text
                    and "سجل تنفيذ الفحوص والأوامر" in html_text
                )
                report_detail = "التقرير موجود ويحتوي سجل التنفيذ وسياسة CSP." if report_ok else "التقرير موجود لكنه يحتاج إلى تحديث أو مراجعة."
        except OSError as exc:
            report_detail = f"تعذر قراءة التقرير: {exc}"
        checks.append(("سلامة تقرير HTML", report_ok, report_detail))

        for name, passed, detail in checks:
            status = "مكتمل" if passed else "يحتاج إجراء"
            _cell(self.quality_table, self.quality_table.rowCount(), (name, status, detail))
        passed = sum(1 for _name, ok, _detail in checks if ok)
        self.quality_summary.setText(
            f"اجتاز التقييم {passed} من {len(checks)} فحوص جودة. "
            "البنود غير المكتملة لا تتحول إلى نتائج أمنية."
        )

    # ---- Restore and navigation ----------------------------------------

    def _refresh_all(self) -> None:
        self._load_scope_values()
        self._load_selected_targets()
        self._refresh_scope_view()
        self._refresh_advisory_view()
        self._refresh_discovery_networks()
        self._refresh_discovery_view()
        self._refresh_targets_view()
        self._refresh_scan_controls()
        self._refresh_services_view()
        self._refresh_verification_controls()
        self._refresh_verification_view()
        self._refresh_service_playbook_view()
        self._refresh_advisory_view()
        self._refresh_remediation_view()
        self._refresh_report_view()
        if self.session_id and hasattr(self, "session_summary"):
            self.session_summary.setText(f"الجلسة الحالية: {self.session_id}")

    def _refresh_environment_view(self) -> None:
        if not self.store or not self.session_id:
            return
        records = [
            item for item in self._session_evidence()
            if item.get("source") == "workflow"
            and str(item.get("title", "")).startswith("وصف بيئة الشبكة الذي أدخله المستخدم")
        ]
        if records:
            self.environment_summary.setText(records[-1]["detail"])
            self.environment_status.setText("تم استعادة معلومات البيئة من الجلسة المحفوظة.")

    @staticmethod
    def _cache_is_fresh(cache: dict | None, *, maximum_age_seconds: int) -> bool:
        if not cache or not isinstance(cache.get("fetched_at"), str):
            return False
        try:
            timestamp = datetime.fromisoformat(
                cache["fetched_at"].replace("Z", "+00:00")
            )
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - timestamp.astimezone(timezone.utc)).total_seconds()
            return 0 <= age <= maximum_age_seconds
        except (TypeError, ValueError):
            return False

    def _refresh_advisory_view(self) -> None:
        if not hasattr(self, "advisory_cpe_combo"):
            return
        current = self.advisory_cpe_combo.currentData()
        self.advisory_cpe_combo.clear()
        if not self.store or not self.session_id:
            self.advisory_lookup_button.setEnabled(False)
            return
        try:
            services = self.store.list_services(self.session_id)
        except (StoreError, OSError) as exc:
            self.advisory_status.setText(f"تعذر قراءة أدلة الخدمات: {exc}")
            self.advisory_lookup_button.setEnabled(False)
            return

        seen: set[tuple[str, int, str]] = set()
        for service in services:
            if (
                service.get("source_type") != "authorized-scan"
                or service.get("ip") not in self.selected_targets
            ):
                continue
            for raw_cpe in service.get("cpes") or []:
                try:
                    cpe = validate_exact_cpe23(raw_cpe)
                except ValueError:
                    continue
                key = (service["ip"], int(service["port"]), cpe)
                if key in seen:
                    continue
                seen.add(key)
                label = (
                    f"{service['ip']} · {service.get('name') or 'خدمة'} "
                    f"TCP/{service['port']} · {service.get('product') or 'منتج غير محدد'} "
                    f"{service.get('version') or ''} · {cpe}"
                )
                self.advisory_cpe_combo.addItem(label, key)
        if current:
            index = self.advisory_cpe_combo.findData(current)
            if index >= 0:
                self.advisory_cpe_combo.setCurrentIndex(index)
        self.advisory_lookup_button.setEnabled(self.advisory_cpe_combo.count() > 0)
        self._render_advisory_evidence()
        if self.advisory_cpe_combo.count() == 0:
            self.advisory_status.setText(
                "لا توجد خدمة محددة ضمن الهدف المختار تحمل CPE 2.3 كاملاً. "
                "لا يبحث SF باسم المنتج أو رقم المنفذ تخمينياً."
            )

    def _render_advisory_evidence(self) -> None:
        if not hasattr(self, "advisory_table"):
            return
        self.advisory_table.setRowCount(0)
        records = [
            item for item in self._session_evidence()
            if item.get("source") == "nvd-cpe-correlation"
        ]
        for record in records:
            payload = record.get("payload") or {}
            candidate = payload.get("candidate") or {}
            cvss = candidate.get("cvss") or {}
            kev = candidate.get("kev_status", "unknown")
            kev_label = {
                "yes": "مدرج في CISA KEV",
                "no": "غير مدرج وقت الجلب",
                "unknown": "حالة غير معروفة",
            }.get(kev, "حالة غير معروفة")
            if candidate:
                title = candidate.get("cve_id") or record.get("title")
                cvss_text = (
                    f"{cvss.get('base_score')} / {cvss.get('severity')} "
                    f"(CVSS {cvss.get('version')})"
                    if cvss.get("base_score") is not None else "لا توجد درجة CVSS في NVD"
                )
                state = "مرشح — يتطلب مراجعة شروط الانطباق"
                summary = str(candidate.get("description") or "")[:180]
            else:
                title = record.get("title", "لا توجد نتائج")
                cvss_text = "—"
                kev_label = "—"
                state = "لا توجد مرشحات مطابقة من NVD"
                summary = record.get("detail", "")
            _cell(
                self.advisory_table,
                self.advisory_table.rowCount(),
                (title, cvss_text, kev_label, state, summary),
            )

    def _lookup_selected_cpe_advisories(self) -> None:
        if not self._require_authorized_scope():
            return
        selected = self.advisory_cpe_combo.currentData()
        if not selected or not self.store or not self.session_id:
            self.advisory_status.setText("لا يوجد CPE محدد من خدمة مصرح بها.")
            return
        target, port, cpe = selected
        if target not in self.selected_targets:
            self.advisory_status.setText("رُفضت المطابقة: الهدف ليس ضمن الأهداف المختارة حالياً.")
            return
        scope_check = self._scope_policy().authorize_target(target)
        if not scope_check.allowed:
            self.advisory_status.setText("رُفضت المطابقة: الهدف خارج النطاق المعتمد.")
            return

        cache_key = f"nvd-cpe:{cpe}"
        force = self.advisory_force_checkbox.isChecked()
        try:
            nvd_cache = self.store.get_advisory_cache(cache_key)
            if nvd_cache and self._cache_is_fresh(nvd_cache, maximum_age_seconds=12 * 60 * 60) and not force:
                result = nvd_cache["payload"]
                self.advisory_status.setText(
                    f"عُرضت نتائج مخزنة محلياً من {nvd_cache['fetched_at']}. "
                    "اختر تحديث النتائج لتجاوز الذاكرة. لم يُجر اتصال خارجي الآن."
                )
            else:
                self.advisory_status.setText(
                    "جار الاتصال بمراجع NVD وCISA. ستُرسل قيمة CPE فقط، لا عنوان الجهاز ولا بيانات الجلسة."
                )
                QApplication.processEvents()
                kev_cache = self.store.get_advisory_cache("cisa-kev-v1")
                if not self._cache_is_fresh(kev_cache, maximum_age_seconds=12 * 60 * 60) or force:
                    try:
                        kev_data = fetch_kev_catalog()
                        self.store.set_advisory_cache(
                            "cisa-kev-v1",
                            source="CISA KEV JSON feed",
                            fetched_at=kev_data["retrieved_at"],
                            payload=kev_data,
                        )
                        kev_cache = self.store.get_advisory_cache("cisa-kev-v1")
                    except AdvisoryLookupError as exc:
                        kev_cache = None
                        self.advisory_status.setText(
                            f"تعذر تحديث CISA KEV؛ ستظل حالة الاستغلال غير معروفة. {exc}"
                        )
                        QApplication.processEvents()
                kev_payload = (kev_cache or {}).get("payload") or {}
                kev_index = kev_payload.get("index") if isinstance(kev_payload, dict) else None
                result = lookup_exact_cpe(
                    cpe,
                    kev_index=kev_index if isinstance(kev_index, dict) else None,
                    kev_catalog_version=kev_payload.get("catalog_version"),
                    kev_catalog_date=kev_payload.get("catalog_date"),
                    kev_warning=(
                        "تعذر تحديث CISA KEV؛ حالة الاستغلال غير معروفة."
                        if not isinstance(kev_index, dict) else None
                    ),
                )
                self.store.set_advisory_cache(
                    cache_key,
                    source="NVD CVE API 2.0 exact CPE lookup",
                    fetched_at=result["retrieved_at"],
                    payload=result,
                )

            results = result.get("results") or []
            if results:
                for candidate in results:
                    cve_id = candidate["cve_id"]
                    title = f"مرشح CPE: {cve_id} · {cpe}"
                    detail = (
                        candidate.get("description", "")
                        + "\n\n"
                        + candidate.get("assessment_note", "")
                    )
                    if candidate.get("kev_status") == "yes":
                        detail += (
                            "\n\nأدرجت CISA هذا المعرف في KEV؛ "
                            "هذا مؤشر أولوية منفصل ولا يثبت انطباقه على الأصل."
                        )
                    self._add_evidence_once(
                        source="nvd-cpe-correlation",
                        category="candidate",
                        title=title,
                        detail=detail[:3900],
                        confidence=0.5,
                        payload={
                            "target": target,
                            "port": port,
                            "cpe": cpe,
                            "product_observed": next((
                                item.get("product") for item in self.store.list_services(self.session_id)
                                if item.get("ip") == target and int(item.get("port", 0)) == port
                            ), None),
                            "candidate": candidate,
                            "match_state": "candidate-needs-manual-configuration-review",
                            "confidence_semantics": "قيمة تخزين محايدة؛ ليست احتمال إصابة أو دليلاً على الاستغلال.",
                        },
                    )
            else:
                title = f"لم تُرجع NVD مرشحاً لهذا CPE: {cpe}"
                self._add_evidence_once(
                    source="nvd-cpe-correlation",
                    category="note",
                    title=title,
                    detail=(
                        "لم تُرجع NVD سجلات CVE لهذا CPE في وقت الاستعلام. "
                        "هذه نتيجة مرجعية محدودة وليست دليلاً على خلو المنتج من الثغرات."
                    ),
                    confidence=0.5,
                    payload={
                        "target": target,
                        "port": port,
                        "cpe": cpe,
                        "candidate_count": 0,
                        "nvd_total_results": result.get("nvd_total_results", 0),
                        "nvd_timestamp": result.get("nvd_timestamp"),
                        "match_state": "no-nvd-cpe-candidates-at-query-time",
                    },
                )
            self._render_advisory_evidence()
            truncated_note = (
                " تنبيه: تجاوز عدد النتائج حد العرض؛ لم تُعرض كل السجلات."
                if result.get("nvd_results_truncated") else ""
            )
            kev_note = f" {result['kev_warning']}" if result.get("kev_warning") else ""
            self.advisory_status.setText(
                f"CPE: {cpe} · مرشحات NVD: {len(results)} · "
                f"تاريخ NVD: {result.get('nvd_timestamp') or 'غير محدد'} · "
                f"CISA KEV: {result.get('kev_catalog_version') or 'غير متاح'}."
                f"{truncated_note}{kev_note}"
            )
            self.advisory_force_checkbox.setChecked(False)
            self._refresh_report_view()
        except (AdvisoryLookupError, OSError, RuntimeError, ValueError, StoreError) as exc:
            self.advisory_status.setText(f"تعذر إتمام مطابقة CPE: {exc}")

    def _refresh_remediation_view(self) -> None:
        if not hasattr(self, "remediation_table"):
            return
        self.remediation_table.setRowCount(0)
        for item in self._session_evidence():
            if item.get("source") != "verification-review":
                continue
            payload = item.get("payload") or {}
            _cell(
                self.remediation_table,
                self.remediation_table.rowCount(),
                (
                    "ملاحظة تحقق",
                    item.get("title"),
                    item.get("detail"),
                    payload.get("recommended_action"),
                    payload.get("post_remediation_verification"),
                ),
            )

    def _refresh_report_view(self) -> None:
        if not hasattr(self, "report_status"):
            return
        if not self.session_id:
            self.report_status.setText("لم تبدأ جلسة بعد.")
            self.report_path_label.clear()
            return
        from sf_desktop import environment
        report = environment.PROJECT_ROOT / "reports" / "output" / f"SF-{self.session_id}.html"
        if report.is_file() and not report.is_symlink():
            self.report_path = str(report)
            self.report_status.setText("يوجد تقرير محفوظ لهذه الجلسة؛ سيُحدّث في المكان نفسه.")
            self.report_path_label.setText(f"المسار: {report}")

    def _refresh_execution_dependent_views(self) -> None:
        self._refresh_verification_view()
        self._refresh_service_playbook_view()
        self._refresh_report_view()

    def _go_step(self, index: int) -> None:
        if not 0 <= index < len(STEPS):
            return
        self.current_step = index
        number, title, detail = STEPS[index]
        self.stack.setCurrentIndex(index)
        self.page_title.setText(f"{number} · {title}")
        self.page_detail.setText(detail)
        self.progress_label.setText(f"الخطوة {index + 1} من 8")
        for position, button in enumerate(self.nav_buttons):
            button.setChecked(position == index)
        self.previous_button.setEnabled(index > 0)
        self.next_button.setVisible(index < 7)
        self.next_button.setText("التالي")

    def _next_step(self) -> None:
        if self.current_step < 7:
            self._go_step(self.current_step + 1)


def create_main_window() -> MainWindow:
    """Factory retained for test and launcher integrations."""
    return MainWindow()
