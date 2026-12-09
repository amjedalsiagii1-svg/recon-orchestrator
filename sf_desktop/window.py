"""SF's focused eight-step desktop workflow.

Only actions that produce a traceable local result are exposed. The current
workflow uses local read-only facts and explicitly authorized passive neighbor
cache data; it does not activate legacy network scanners or exploit modules.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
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

from sf_desktop.advisor import review_local_services
from sf_desktop.execution import CommandExecutor
from sf_desktop.local_audit import collect_local_snapshot, collect_neighbor_snapshot
from sf_desktop.reporting import ReportError, generate_session_report
from sf_desktop.scope_guard import MAX_SCOPE_ADDRESSES, validate_scope_entry
from sf_desktop.storage import SFStore, StoreError


APP_STYLE = """
QMainWindow, QWidget {
    background: #0b1220;
    color: #e5edf7;
    font-family: "Noto Sans Arabic", "Noto Sans", "DejaVu Sans", sans-serif;
    font-size: 13px;
}
QFrame#Sidebar { background: #101a2b; border-left: 1px solid #26364d; }
QFrame#TopBar, QFrame#Card, QFrame#Hero, QFrame#Notice {
    background: #111d2e; border: 1px solid #26364d; border-radius: 13px;
}
QFrame#Hero { background: #102b35; border: 1px solid #23616a; }
QFrame#Notice { background: #2b2518; border: 1px solid #66502b; }
QLabel#BrandMark { color: #65d6c5; font-size: 29px; font-weight: 900; letter-spacing: 2px; }
QLabel#BrandCaption, QLabel#Muted { color: #91a4bd; }
QLabel#PageTitle { font-size: 23px; font-weight: 800; color: #f4f8fc; }
QLabel#SectionTitle { font-size: 16px; font-weight: 700; color: #edf4fb; }
QLabel#Metric { font-size: 22px; font-weight: 800; color: #72ddca; }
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
QPushButton#ActionButton {
    background: #176b69; color: #ffffff; border: 0; font-weight: 700;
}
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
    ("01", "بيئة الشبكة", "تحديد نوع البيئة وقراءة معلومات الجهاز المحلي."),
    ("02", "الأجهزة", "عرض الأجهزة التي ظهرت مسبقاً في جدول الجوار المحلي."),
    ("03", "النطاق", "اعتماد عناوين خاصة محددة قبل أي تقييم لاحق."),
    ("04", "الخدمات", "عرض الأصول والخدمات التي تتوفر عنها أدلة فعلية."),
    ("05", "تقييم المخاطر", "مراجعة إعدادات الخدمات المرصودة دون اختلاق ثغرات."),
    ("06", "المعالجة", "استخراج خطوات معالجة مرتبطة بكل دليل."),
    ("07", "التقرير", "إنشاء تقرير HTML واحد للجلسة."),
    ("08", "ضمان الجودة", "التحقق من اكتمال السجلات وسلامة التقرير."),
)


def _label(value: str, name: str = "") -> QLabel:
    label = QLabel(value)
    label.setWordWrap(True)
    if name:
        label.setObjectName(name)
    return label


def _page() -> tuple[QWidget, QVBoxLayout]:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(4, 4, 4, 4)
    layout.setSpacing(14)
    return widget, layout


def _table(headers: list[str], max_height: int | None = None) -> QTableWidget:
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.setAlternatingRowColors(True)
    widget.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    widget.setWordWrap(True)
    widget.horizontalHeader().setStretchLastSection(True)
    if max_height:
        widget.setMaximumHeight(max_height)
    return widget


class MainWindow(QMainWindow):
    """Eight-stage SF assessment workflow."""

    NAV_ITEMS = [(title, index) for index, (_number, title, _detail) in enumerate(STEPS)]

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SF | منصة التقييم الأمني")
        self.setMinimumSize(1080, 700)
        self.resize(1360, 840)

        try:
            self.store: SFStore | None = SFStore()
            self._storage_error: str | None = None
        except (OSError, StoreError) as exc:
            self.store = None
            self._storage_error = str(exc)

        self.session_id: str | None = None
        self.current_step = 0
        self.scope_values: list[str] = []
        self.local_services: list[dict] = []
        self.local_reviews: list[dict[str, str]] = []
        self.report_path: str | None = None
        self._load_latest_open_session()
        self._build_ui()
        self._refresh_all()
        self._go_step(0)

    def _load_latest_open_session(self) -> None:
        if self.store is None:
            return
        try:
            sessions = self.store.list_sessions(limit=1)
            if sessions and sessions[0]["status"] == "open":
                self.session_id = sessions[0]["id"]
                self._load_scope_values()
        except (StoreError, OSError):
            return

    def _build_ui(self) -> None:
        root_widget = QWidget()
        root = QHBoxLayout(root_widget)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(230)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(15, 22, 15, 18)
        side.setSpacing(7)
        side.addWidget(_label("SF", "BrandMark"))
        side.addWidget(_label("مسار التقييم الأمني", "BrandCaption"))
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
        side.addWidget(_label("ثماني خطوات فقط", "BrandCaption"))
        side.addWidget(_label("تحليل محلي ومصرّح", "BrandCaption"))

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(22, 18, 22, 18)
        content_layout.setSpacing(13)

        top = QFrame()
        top.setObjectName("TopBar")
        top_layout = QHBoxLayout(top)
        top_layout.setContentsMargins(17, 11, 17, 11)
        title_box = QVBoxLayout()
        self.page_title = _label("بيئة الشبكة", "PageTitle")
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
            self._build_devices_step,
            self._build_scope_step,
            self._build_services_step,
            self._build_risk_step,
            self._build_remediation_step,
            self._build_report_step,
            self._build_quality_step,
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
        box.addWidget(_label("ابدأ من بيئة الشبكة", "SectionTitle"))
        box.addWidget(_label(
            "يقرأ SF معلومات جهاز Kali الحالي فقط: واجهات الاتصال والعناوين والبوابة وDNS "
            "ومنافذ الاستماع المحلية. اختر نوع البيئة ثم ابدأ التقييم.",
            "Muted",
        ))
        layout.addWidget(hero)

        row = QHBoxLayout()
        row.addWidget(_label("نوع بيئة الشبكة", "SectionTitle"))
        self.network_profile = QComboBox()
        self.network_profile.addItems([
            "شبكة منزلية",
            "شبكة مؤسسة أو شركة",
            "شبكة ضيوف",
            "نقطة اتصال هاتف",
            "مزود إنترنت لاسلكي",
            "شبكة عامة أو بوابة دخول",
            "أخرى / غير معروف",
        ])
        row.addWidget(self.network_profile, 1)
        layout.addLayout(row)

        self.start_button = QPushButton("ابدأ التقييم واجمع معلومات البيئة")
        self.start_button.setObjectName("ActionButton")
        self.start_button.clicked.connect(self._start_or_refresh_assessment)
        layout.addWidget(self.start_button)

        self.session_summary = _label("لم يبدأ تقييم بعد.", "SectionTitle")
        layout.addWidget(self.session_summary)
        self.environment_summary = _label(
            "بعد بدء التقييم ستظهر هنا معلومات الاتصال التي قرأها SF من جهازك.",
            "Muted",
        )
        layout.addWidget(self.environment_summary)
        self.environment_status = _label("", "Muted")
        layout.addWidget(self.environment_status)
        layout.addStretch(1)
        return page

    def _build_devices_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("الأجهزة التي رصدها النظام مسبقاً", "SectionTitle"))
        layout.addWidget(_label(
            "يقرأ SF جدول ARP/NDP المحفوظ داخل النظام فقط. لا يرسل طلبات اكتشاف ولا يفحص الشبكة. "
            "قد تكون القائمة ناقصة أو تحتوي سجلات قديمة؛ غياب جهاز منها لا يعني أنه غير موجود.",
            "Muted",
        ))
        self.neighbor_authorization = QCheckBox(
            "أؤكد أن لدي صلاحية تقييم الأجهزة التي سأضيفها لاحقاً إلى النطاق."
        )
        layout.addWidget(self.neighbor_authorization)
        self.neighbor_button = QPushButton("قراءة جدول الأجهزة المحلي")
        self.neighbor_button.setObjectName("ActionButton")
        self.neighbor_button.clicked.connect(self._read_neighbor_cache)
        layout.addWidget(self.neighbor_button)
        self.neighbor_table = _table(["عنوان IP", "عنوان MAC", "الحالة"])
        self.neighbor_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.neighbor_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        layout.addWidget(self.neighbor_table, 1)
        self.neighbor_status = _label("لم تتم قراءة جدول الأجهزة بعد.", "Muted")
        layout.addWidget(self.neighbor_status)
        return page

    def _build_scope_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("النطاق الذي ستقتصر عليه المراجعة", "SectionTitle"))
        layout.addWidget(_label(
            "أضف عنوان IP خاصاً أو شبكة CIDR صغيرة. يقبل SF العناوين الخاصة والمحلية فقط، "
            "ويرفض أسماء المضيفين والعناوين العامة والنطاقات الواسعة.",
            "Muted",
        ))
        layout.addWidget(_label(
            "يُستخدم تأكيد التفويض من الخطوة الثانية عند اعتماد أي عنوان أو شبكة هنا.",
            "Muted",
        ))
        row = QHBoxLayout()
        self.scope_input = QLineEdit()
        self.scope_input.setPlaceholderText("مثال: 192.168.1.10 أو 192.168.1.0/24")
        row.addWidget(self.scope_input, 1)
        self.scope_add_button = QPushButton("إضافة النطاق")
        self.scope_add_button.setObjectName("ActionButton")
        self.scope_add_button.clicked.connect(self._add_scope_entry)
        row.addWidget(self.scope_add_button)
        layout.addLayout(row)
        self.scope_device_button = QPushButton("اعتماد الجهاز المحدد من الخطوة 2")
        self.scope_device_button.clicked.connect(self._add_selected_neighbor_to_scope)
        layout.addWidget(self.scope_device_button)
        self.scope_table = _table(["النطاق المعتمد", "التحقق", "النتيجة"])
        layout.addWidget(self.scope_table, 1)
        self.scope_status = _label("لم تتم إضافة نطاق بعد.", "Muted")
        layout.addWidget(self.scope_status)
        return page

    def _build_services_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("الأصول والخدمات التي تتوفر عنها أدلة", "SectionTitle"))
        layout.addWidget(_label(
            "يعرض الجدول الأجهزة من مصادرها المسجلة، والخدمات المحلية التي يستمع لها جهاز Kali. "
            "لا تُنسب منافذ الجهاز المحلي إلى الأجهزة الأخرى، ولا تُعرض خدمة لم يتم رصدها.",
            "Muted",
        ))
        self.assets_table = _table(["عنوان IP", "اسم الجهاز", "MAC", "الحالة", "مصدر الدليل"], 230)
        layout.addWidget(self.assets_table)
        layout.addWidget(_label("منافذ الاستماع على جهاز Kali الحالي", "SectionTitle"))
        self.services_table = _table([
            "البروتوكول", "المنفذ", "الحالة المحلية", "عنوان الربط", "المصدر"
        ])
        layout.addWidget(self.services_table, 1)
        self.inventory_status = _label("", "Muted")
        layout.addWidget(self.inventory_status)
        return page

    def _build_risk_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("نتائج مراجعة الإعدادات", "SectionTitle"))
        layout.addWidget(_label(
            "يحلل SF عناوين ربط مقابس الجهاز المحلي ويشرح ما يستحق المراجعة. "
            "هذه النتائج ليست فحص ثغرات، ولا تثبت إمكانية الوصول عن بعد.",
            "Muted",
        ))
        self.risk_button = QPushButton("حلّل أدلة الخدمات المسجلة")
        self.risk_button.setObjectName("ActionButton")
        self.risk_button.clicked.connect(self._run_risk_review)
        layout.addWidget(self.risk_button)
        self.risk_table = _table([
            "المنفذ", "التصنيف", "عنوان الربط", "الملاحظة", "الإجراء المقترح"
        ])
        layout.addWidget(self.risk_table, 1)
        self.risk_status = _label("لم تبدأ مراجعة الإعدادات بعد.", "Muted")
        layout.addWidget(self.risk_status)
        return page

    def _build_remediation_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("خطة المعالجة المرتبطة بالأدلة", "SectionTitle"))
        layout.addWidget(_label(
            "تظهر هنا خطوات المراجعة والإصلاح الناتجة عن الأدلة الفعلية. "
            "SF لا يغيّر إعدادات الجهاز ولا يوقف الخدمات تلقائياً.",
            "Muted",
        ))
        self.remediation_button = QPushButton("إنشاء خطة المعالجة وحفظها")
        self.remediation_button.setObjectName("ActionButton")
        self.remediation_button.clicked.connect(self._save_remediation_plan)
        layout.addWidget(self.remediation_button)
        self.remediation_table = _table(["البند", "سبب المراجعة", "الخطوة المقترحة"])
        layout.addWidget(self.remediation_table, 1)
        self.remediation_status = _label("", "Muted")
        layout.addWidget(self.remediation_status)
        return page

    def _build_report_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("التقرير النهائي", "SectionTitle"))
        layout.addWidget(_label(
            "ينشئ SF ملف HTML واحداً للجلسة الحالية ويحدّث الملف نفسه عند إعادة التوليد. "
            "يحتوي التقرير على الأصول والأدلة والملاحظات وخطة المعالجة وحدود ما تم فحصه فعلياً.",
            "Muted",
        ))
        self.report_button = QPushButton("إنشاء / تحديث تقرير HTML")
        self.report_button.setObjectName("ActionButton")
        self.report_button.clicked.connect(self._generate_report)
        layout.addWidget(self.report_button)
        self.report_status = _label("لم يُنشأ التقرير بعد.", "SectionTitle")
        layout.addWidget(self.report_status)
        self.report_path_label = _label("", "Muted")
        layout.addWidget(self.report_path_label)
        layout.addStretch(1)
        return page

    def _build_quality_step(self) -> QWidget:
        page, layout = _page()
        layout.addWidget(_label("مراجعة جودة التقييم", "SectionTitle"))
        layout.addWidget(_label(
            "يتحقق SF من وجود الجلسة والأدلة والنطاق والتقرير، ويكشف العناصر الناقصة قبل اعتماد النتيجة.",
            "Muted",
        ))
        self.quality_button = QPushButton("نفّذ مراجعة الجودة النهائية")
        self.quality_button.setObjectName("ActionButton")
        self.quality_button.clicked.connect(self._run_quality_review)
        layout.addWidget(self.quality_button)
        self.quality_table = _table(["الفحص", "الحالة", "التفاصيل"])
        layout.addWidget(self.quality_table, 1)
        self.quality_summary = _label("لم تُنفّذ مراجعة الجودة بعد.", "Muted")
        layout.addWidget(self.quality_summary)
        return page

    def _recorded_local_command(self, program: str, arguments) -> str:
        if not self.store or not self.session_id:
            raise StoreError("لا توجد جلسة مفتوحة لتسجيل تنفيذ الأمر")
        check_ids = {
            ("ip", ("-j", "address", "show")): "network.interfaces",
            ("ip", ("-j", "route", "show", "table", "main")): "network.routes",
            ("ip", ("-j", "neigh", "show")): "network.neighbors",
            ("ss", ("-H", "-lntu")): "network.listeners",
        }
        key = (program, tuple(arguments))
        check_id = check_ids.get(key)
        if check_id is None:
            raise ValueError("الأمر غير موجود في قائمة SF المحلية المسموحة")
        result = CommandExecutor(self.store, self.session_id).run_local(check_id)
        if result.status != "success":
            raise RuntimeError(
                f"{result.interpretation}\n{result.stderr}".strip()
            )
        return result.stdout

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
                "انتقل إلى الخطوة الأولى وابدأ التقييم قبل استخدام هذه الخطوة.",
            )
            return False
        return True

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
            digest = hashlib.sha256(
                snapshot.fingerprint_json().encode("utf-8")
            ).hexdigest()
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
            profile_title = f"تصنيف بيئة الشبكة: {profile}"
            if not self._evidence_exists("workflow", profile_title):
                detail = (
                    f"نوع البيئة الذي حدده المستخدم: {profile}.\n"
                    f"الجهاز: {snapshot.hostname}.\n"
                    f"الواجهة الافتراضية: {snapshot.default_interface or 'غير معروفة'}.\n"
                    f"البوابة: {snapshot.default_gateway or 'غير متاحة'}.\n"
                    "هذا التصنيف وصفي ولا يثبت نوع مزود الخدمة أو ملكية الشبكة."
                )
                self.store.add_evidence(
                    self.session_id,
                    source="workflow",
                    category="configuration",
                    title=profile_title,
                    detail=detail,
                    confidence=0.8,
                    payload={
                        "network_type": profile,
                        "provenance": "user-selected-plus-local-observation",
                        "verification_status": "partly-user-classified",
                        "interfaces": list(snapshot.interfaces),
                        "default_gateway": snapshot.default_gateway,
                        "default_interface": snapshot.default_interface,
                        "dns_servers": list(snapshot.dns_servers),
                        "warnings": list(snapshot.warnings),
                    },
                )
            interface_text = "، ".join(
                f"{item['name']} ({item['state']})" for item in snapshot.interfaces
            ) or "لم تُكتشف واجهات نشطة"
            self.session_summary.setText(
                f"الجلسة الحالية: {session['name']} · {self.session_id}"
            )
            self.environment_summary.setText(
                f"الجهاز: {snapshot.hostname}\n"
                f"الواجهات: {interface_text}\n"
                f"البوابة: {snapshot.default_gateway or 'غير متاحة'}\n"
                f"DNS: {'، '.join(snapshot.dns_servers) or 'غير متاح'}\n"
                f"العناوين المحلية: {len(snapshot.assets)} · "
                f"منافذ الاستماع: {len(snapshot.services)}"
            )
            self.environment_status.setText(
                "حُفظت لقطة البيئة المحلية."
                + (" لم تتغير عن اللقطة السابقة." if result["duplicate"] else " أُضيفت إلى الجلسة.")
            )
            if snapshot.warnings:
                self.environment_status.setText(
                    self.environment_status.text() + " ملاحظات: " + " ".join(snapshot.warnings)
                )
            self._refresh_all()
        except (OSError, RuntimeError, ValueError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر بدء التقييم", str(exc))

    def _read_neighbor_cache(self) -> None:
        if not self._require_session():
            return
        if not self.neighbor_authorization.isChecked():
            QMessageBox.warning(
                self, "تأكيد التفويض مطلوب",
                "أكد أولاً أنك تملك الشبكة أو لديك تفويض صريح من مالكها.",
            )
            return
        try:
            snapshot = collect_neighbor_snapshot(self._recorded_local_command)
            devices = [dict(item) for item in snapshot.devices]
            self.neighbor_table.setRowCount(0)
            if not devices:
                self.neighbor_status.setText(
                    "جدول الجوار لا يحتوي حالياً على أجهزة محلية قابلة للعرض. "
                    + " ".join(snapshot.warnings)
                )
                return
            encoded = json.dumps(
                devices, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            digest = hashlib.sha256(encoded).hexdigest()
            result = self.store.import_inventory(
                self.session_id,
                source_name="جدول الجوار المحلي",
                source_type="neighbor-readonly",
                sha256=digest,
                assets=devices,
                services=[],
                authorization_confirmed=True,
            )
            for device in devices:
                row = self.neighbor_table.rowCount()
                self.neighbor_table.insertRow(row)
                values = (
                    device["ip"], device.get("mac") or "غير متاح",
                    "نشط حسب الذاكرة المحلية" if device["state"] == "up" else "حالة غير مؤكدة",
                )
                for col, value in enumerate(values):
                    self.neighbor_table.setItem(row, col, QTableWidgetItem(str(value)))
            self.neighbor_status.setText(
                f"الأجهزة الموجودة في الذاكرة المحلية: {len(devices)}. "
                + ("هذه اللقطة محفوظة مسبقاً." if result["duplicate"] else "تم حفظ المصدر والتفويض.")
            )
            self._refresh_neighbor_view()
            self._refresh_services_view()
        except (OSError, RuntimeError, ValueError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر قراءة جدول الأجهزة", str(exc))

    def _load_scope_values(self) -> None:
        self.scope_values = []
        if not self.store or not self.session_id:
            return
        try:
            for item in self.store.list_evidence(self.session_id):
                if item["source"] == "user-approved-scope":
                    scope = (item.get("payload") or {}).get("scope")
                    if isinstance(scope, str) and scope not in self.scope_values:
                        self.scope_values.append(scope)
        except (StoreError, OSError):
            return

    def _add_scope_entry(self) -> None:
        if not self._require_session():
            return
        if not self.neighbor_authorization.isChecked():
            QMessageBox.warning(
                self, "تأكيد التفويض مطلوب",
                "انتقل إلى الخطوة الثانية وأكد صلاحية تقييم هذه الشبكة قبل اعتماد النطاق.",
            )
            return
        raw = self.scope_input.text().strip()
        check = validate_scope_entry(raw)
        if not check.allowed or not check.normalized:
            self.scope_status.setText("رُفض النطاق: " + check.reason)
            return
        requested_network = ipaddress.ip_network(check.normalized, strict=True)
        existing_networks = [
            ipaddress.ip_network(value, strict=True) for value in self.scope_values
        ]
        if any(
            requested_network.version == existing.version
            and requested_network.overlaps(existing)
            for existing in existing_networks
        ):
            self.scope_status.setText("هذا النطاق يتداخل مع نطاق معتمد سابقاً.")
            return
        total_addresses = sum(network.num_addresses for network in existing_networks)
        if total_addresses + requested_network.num_addresses > MAX_SCOPE_ADDRESSES:
            self.scope_status.setText(
                f"مجموع العناوين في النطاق يتجاوز الحد المسموح ({MAX_SCOPE_ADDRESSES})."
            )
            return
        try:
            self.store.add_evidence(
                self.session_id,
                source="user-approved-scope",
                category="asset",
                title="نطاق التقييم المعتمد",
                detail=(
                    f"أضاف المستخدم النطاق {check.normalized} وأكد ملكيته أو وجود تفويض مكتوب. "
                    "لم يُجر اتصال بهذا النطاق."
                ),
                confidence=1.0,
                payload={
                    "scope": check.normalized,
                    "authorization_confirmed": True,
                    "verification_status": "user-attested",
                },
            )
            self.scope_values.append(check.normalized)
            self.scope_input.clear()
            self._refresh_scope_view()
            self._refresh_services_view()
        except (ValueError, StoreError, OSError) as exc:
            QMessageBox.warning(self, "تعذر حفظ النطاق", str(exc))

    def _add_selected_neighbor_to_scope(self) -> None:
        row = self.neighbor_table.currentRow()
        item = self.neighbor_table.item(row, 0) if row >= 0 else None
        if item is None:
            self.scope_status.setText("حدد جهازاً من جدول الخطوة الثانية أولاً.")
            return
        self.scope_input.setText(item.text())
        self._add_scope_entry()

    def _refresh_scope_view(self) -> None:
        if not hasattr(self, "scope_table"):
            return
        self.scope_table.setRowCount(0)
        for value in self.scope_values:
            row = self.scope_table.rowCount()
            self.scope_table.insertRow(row)
            check = validate_scope_entry(value)
            values = (
                value,
                "IP" if "/" not in value else "CIDR",
                "صالح ضمن سياسة SF" if check.allowed else "مرفوض",
            )
            for col, item in enumerate(values):
                self.scope_table.setItem(row, col, QTableWidgetItem(item))
        self.scope_status.setText(
            f"النطاقات المعتمدة في هذه الجلسة: {len(self.scope_values)}"
        )

    def _refresh_services_view(self) -> None:
        if not hasattr(self, "assets_table") or not self.store or not self.session_id:
            return
        self.assets_table.setRowCount(0)
        self.services_table.setRowCount(0)
        try:
            assets = self.store.list_assets(self.session_id)
            services = self.store.list_services(self.session_id)
        except (StoreError, OSError) as exc:
            self.inventory_status.setText(f"تعذر قراءة الأدلة: {exc}")
            return

        scope_networks = [
            ipaddress.ip_network(value, strict=True) for value in self.scope_values
        ]
        omitted_out_of_scope = 0
        for asset in assets:
            source_type = asset.get("source_type")
            if source_type == "neighbor-readonly":
                address = ipaddress.ip_address(asset["ip"])
                if not any(
                    address.version == network.version and address in network
                    for network in scope_networks
                ):
                    omitted_out_of_scope += 1
                    continue
            row = self.assets_table.rowCount()
            self.assets_table.insertRow(row)
            source = {
                "local-readonly": "الجهاز الحالي",
                "neighbor-readonly": "ذاكرة الجوار المحلية",
            }.get(source_type, asset.get("source_name") or "ملف محفوظ")
            values = (
                asset["ip"], asset.get("hostname") or "—",
                asset.get("mac") or "—", asset.get("state") or "غير معروف", source,
            )
            for col, value in enumerate(values):
                self.assets_table.setItem(row, col, QTableWidgetItem(str(value)))

        for service in services:
            row = self.services_table.rowCount()
            self.services_table.insertRow(row)
            source_type = service.get("source_type")
            source = "الجهاز الحالي" if source_type == "local-readonly" else (
                "ملف محفوظ" if source_type == "file" else "مصدر محلي"
            )
            values = (
                service["protocol"].upper(), str(service["port"]),
                service["state"], service.get("extra_info") or "غير متاح", source,
            )
            for col, value in enumerate(values):
                self.services_table.setItem(row, col, QTableWidgetItem(str(value)))
        self.local_services = [item for item in services if item.get("source_type") == "local-readonly"]
        self.inventory_status.setText(
            f"الأصول الظاهرة ضمن النطاق: {self.assets_table.rowCount()} · "
            f"أجهزة الجوار المستبعدة خارج النطاق: {omitted_out_of_scope} · "
            f"الخدمات المسجلة: {len(services)} · "
            f"منافذ الاستماع المحلية على جهازك: {len(self.local_services)}"
        )

    def _run_risk_review(self) -> None:
        if not self._require_session():
            return
        try:
            self._refresh_services_view()
            self.local_reviews = review_local_services(self.local_services)
            self.risk_table.setRowCount(0)
            for review in self.local_reviews:
                row = self.risk_table.rowCount()
                self.risk_table.insertRow(row)
                values = (
                    f"{review['port']}/{review['protocol']}",
                    review["classification"], review["addresses"],
                    review["detail"], review["action"],
                )
                for col, value in enumerate(values):
                    self.risk_table.setItem(row, col, QTableWidgetItem(value))
                if not self._evidence_exists("local-review", review["title"]):
                    self.store.add_evidence(
                        self.session_id,
                        source="local-review",
                        category="configuration",
                        title=review["title"],
                        detail=review["detail"],
                        confidence=0.9,
                        payload={
                            "classification": review["classification"],
                            "recommended_action": review["action"],
                            "addresses": review["addresses"],
                            "protocol": review["protocol"],
                            "port": review["port"],
                            "verification_status": "observed-locally",
                        },
                    )
            if not self.local_reviews and not self._evidence_exists(
                "local-review", "اكتمل تحليل الخدمات المحلية"
            ):
                self.store.add_evidence(
                    self.session_id,
                    source="local-review",
                    category="configuration",
                    title="اكتمل تحليل الخدمات المحلية",
                    detail=(
                        "لم يرصد النظام مقابس TCP/UDP محلية مستمعة في وقت الجمع. "
                        "هذا لا يثبت خلو الجهاز من الثغرات أو الخدمات الأخرى."
                    ),
                    confidence=0.9,
                    payload={"verification_status": "observed-locally", "service_count": 0},
                )
            self._refresh_risk_view()
            self.risk_status.setText(
                f"اكتملت مراجعة {len(self.local_reviews)} خدمة محلية. "
                "النتائج إعدادات تستحق المراجعة وليست ثغرات مؤكدة."
            )
        except (OSError, RuntimeError, ValueError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر تحليل الأدلة", str(exc))

    def _save_remediation_plan(self) -> None:
        if not self._require_session():
            return
        self._refresh_services_view()
        reviews = review_local_services(self.local_services)
        self.remediation_table.setRowCount(0)
        try:
            if not reviews:
                title = "خطة المعالجة: لا توجد خدمات محلية مرصودة"
                detail = (
                    "لم ينتج تحليل الخدمات المحلية عناصر معالجة. "
                    "يجب عدم تفسير ذلك على أنه إثبات لخلو الجهاز من المخاطر."
                )
                if not self._evidence_exists("remediation-plan", title):
                    self.store.add_evidence(
                        self.session_id, source="remediation-plan", category="note",
                        title=title, detail=detail, confidence=0.9,
                        payload={"status": "reviewed-no-items"},
                    )
                self._refresh_remediation_view()
                self.remediation_status.setText("اكتملت مراجعة المعالجة؛ لا توجد عناصر مستخلصة من الخدمات المرصودة.")
                return

            for review in reviews:
                title = "خطة المعالجة: " + review["title"]
                detail = review["detail"] + "\nالإجراء المقترح: " + review["action"]
                row = self.remediation_table.rowCount()
                self.remediation_table.insertRow(row)
                for col, value in enumerate((review["title"], review["detail"], review["action"])):
                    self.remediation_table.setItem(row, col, QTableWidgetItem(value))
                if not self._evidence_exists("remediation-plan", title):
                    self.store.add_evidence(
                        self.session_id, source="remediation-plan", category="note",
                        title=title, detail=detail, confidence=0.9,
                        payload={
                            "status": "planned",
                            "classification": review["classification"],
                            "recommended_action": review["action"],
                            "port": review["port"],
                            "protocol": review["protocol"],
                        },
                    )
            self._refresh_remediation_view()
            self.remediation_status.setText(f"تم حفظ {len(reviews)} بنداً في خطة المعالجة.")
        except (OSError, ValueError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر حفظ خطة المعالجة", str(exc))

    def _generate_report(self) -> None:
        if not self._require_session():
            return
        try:
            path = generate_session_report(self.store, self.session_id)
            self.report_path = str(path)
            self.report_status.setText("تم إنشاء التقرير أو تحديث التقرير الموجود للجلسة نفسها.")
            self.report_path_label.setText(f"المسار: {path}")
        except (ReportError, OSError, StoreError) as exc:
            QMessageBox.warning(self, "تعذر إنشاء التقرير", str(exc))

    def _run_quality_review(self) -> None:
        self.quality_table.setRowCount(0)
        checks: list[tuple[str, bool, str]] = []
        session = self._active_session()
        checks.append(("جلسة التقييم", bool(session and session["status"] == "open"),
                       "الجلسة موجودة ومفتوحة." if session and session["status"] == "open" else "ابدأ جلسة من الخطوة الأولى."))
        evidence = []
        assets = []
        services = []
        imports = []
        if self.store and self.session_id:
            try:
                evidence = self.store.list_evidence(self.session_id)
                assets = self.store.list_assets(self.session_id)
                services = self.store.list_services(self.session_id)
                imports = self.store.list_imports(self.session_id)
            except (StoreError, OSError):
                pass
        checks.append(("لقطة بيئة الجهاز", any(x.get("source_type") == "local-readonly" for x in imports),
                       "مصدر محلي محفوظ." if any(x.get("source_type") == "local-readonly" for x in imports) else "لم تُجمع بيئة الجهاز بعد."))
        checks.append(("النطاق المصرح", bool(self.scope_values),
                       f"عدد النطاقات المعتمدة: {len(self.scope_values)}." if self.scope_values else "لم يُحدد نطاق؛ لا تُنسب النتائج لأي جهاز آخر."))
        checks.append(("مصادر الأجهزة", bool(assets),
                       f"عدد الأصول المسجلة: {len(assets)}." if assets else "لا توجد أصول مسجلة."))
        reviews_done = any(x["source"] == "local-review" for x in evidence)
        checks.append(("مراجعة الإعدادات", reviews_done,
                       "تم توثيق نتيجة المراجعة." if reviews_done else "لم تُنفذ مراجعة الخطوة الخامسة."))
        plan_done = any(x["source"] == "remediation-plan" for x in evidence)
        checks.append(("خطة المعالجة", plan_done,
                       "تم حفظ نتيجة مراجعة المعالجة." if plan_done else "لم تحفظ خطة المعالجة بعد."))

        report_ok = False
        report_detail = "أنشئ التقرير في الخطوة السابعة."
        try:
            if self.session_id:
                from sf_desktop import environment
                report = environment.PROJECT_ROOT / "reports" / "output" / f"SF-{self.session_id}.html"
                if report.is_file() and not report.is_symlink():
                    html_text = report.read_text(encoding="utf-8")
                    report_ok = (
                        self.session_id in html_text
                        and "default-src 'none'" in html_text
                        and "تقرير جلسة التقييم" in html_text
                    )
                    report_detail = "التقرير موجود واجتاز فحوص المحتوى الأساسية." if report_ok else "التقرير موجود لكنه يحتاج إلى إعادة توليد أو مراجعة."
        except OSError as exc:
            report_detail = f"تعذر قراءة التقرير: {exc}"
        checks.append(("سلامة تقرير HTML", report_ok, report_detail))

        for name, passed, detail in checks:
            row = self.quality_table.rowCount()
            self.quality_table.insertRow(row)
            values = (name, "مكتمل" if passed else "يحتاج إجراء", detail)
            for col, value in enumerate(values):
                self.quality_table.setItem(row, col, QTableWidgetItem(value))
        passed_count = sum(1 for _name, passed, _detail in checks if passed)
        self.quality_summary.setText(
            f"اكتملت {passed_count} من {len(checks)} فحوص الجودة. "
            "أي بند ناقص يظهر بوضوح ولا يتحول تلقائياً إلى نتيجة أمنية."
        )

    def _session_evidence(self) -> list[dict]:
        if not self.store or not self.session_id:
            return []
        try:
            return self.store.list_evidence(self.session_id)
        except (StoreError, OSError):
            return []

    def _refresh_all(self) -> None:
        self._load_scope_values()
        self._refresh_scope_view()
        self._refresh_neighbor_view()
        self._refresh_services_view()
        self._refresh_environment_view()
        self._refresh_risk_view()
        self._refresh_remediation_view()
        self._refresh_report_view()
        if self.session_id:
            self.session_summary.setText(f"الجلسة الحالية: {self.session_id}")

    def _refresh_environment_view(self) -> None:
        if not hasattr(self, "environment_summary"):
            return
        records = [
            item for item in self._session_evidence()
            if item.get("source") == "workflow"
            and str(item.get("title", "")).startswith("تصنيف بيئة الشبكة:")
        ]
        if records:
            latest = records[-1]
            self.environment_summary.setText(latest["detail"])
            self.environment_status.setText("تم استعادة ملخص بيئة الشبكة من الجلسة المحفوظة.")
        elif not self.session_id:
            self.environment_summary.setText("بعد بدء التقييم ستظهر هنا معلومات الاتصال التي قرأها SF من جهازك.")

    def _refresh_risk_view(self) -> None:
        if not hasattr(self, "risk_table"):
            return
        self.risk_table.setRowCount(0)
        records = [
            item for item in self._session_evidence()
            if item.get("source") == "local-review"
        ]
        for record in records:
            payload = record.get("payload") or {}
            if payload.get("service_count") == 0:
                self.risk_status.setText("اكتملت المراجعة؛ لم تُرصد خدمات محلية مستمعة وقت الجمع.")
                continue
            row = self.risk_table.rowCount()
            self.risk_table.insertRow(row)
            values = (
                f"{payload.get('port', '—')}/{payload.get('protocol', '—')}",
                payload.get("classification", "مراجعة"),
                payload.get("addresses", "غير متاح"),
                record.get("detail", ""),
                payload.get("recommended_action", ""),
            )
            for col, value in enumerate(values):
                self.risk_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _refresh_remediation_view(self) -> None:
        if not hasattr(self, "remediation_table"):
            return
        self.remediation_table.setRowCount(0)
        records = [
            item for item in self._session_evidence()
            if item.get("source") == "remediation-plan"
        ]
        for record in records:
            payload = record.get("payload") or {}
            if payload.get("status") == "reviewed-no-items":
                self.remediation_status.setText("اكتملت مراجعة المعالجة؛ لا توجد عناصر مستخلصة من الخدمات المرصودة.")
                continue
            row = self.remediation_table.rowCount()
            self.remediation_table.insertRow(row)
            detail = record.get("detail", "")
            action = detail.split("الإجراء المقترح: ", 1)[-1] if "الإجراء المقترح: " in detail else detail
            values = (record.get("title", ""), detail, action)
            for col, value in enumerate(values):
                self.remediation_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _refresh_report_view(self) -> None:
        if not hasattr(self, "report_status"):
            return
        if not self.session_id:
            self.report_status.setText("لم يبدأ تقييم بعد.")
            self.report_path_label.clear()
            return
        from sf_desktop import environment
        report = environment.PROJECT_ROOT / "reports" / "output" / f"SF-{self.session_id}.html"
        if report.is_file() and not report.is_symlink():
            self.report_path = str(report)
            self.report_status.setText("يوجد تقرير محفوظ لهذه الجلسة؛ سيُحدّث في المكان نفسه.")
            self.report_path_label.setText(f"المسار: {report}")

    def _refresh_neighbor_view(self) -> None:
        if not hasattr(self, "neighbor_table"):
            return
        self.neighbor_table.setRowCount(0)
        if not self.store or not self.session_id:
            return
        try:
            devices = [
                item for item in self.store.list_assets(self.session_id)
                if item.get("source_type") == "neighbor-readonly"
            ]
        except (StoreError, OSError):
            return
        for device in devices:
            row = self.neighbor_table.rowCount()
            self.neighbor_table.insertRow(row)
            values = (
                device["ip"],
                device.get("mac") or "غير متاح",
                "نشط حسب الذاكرة المحلية" if device.get("state") == "up" else "حالة غير مؤكدة",
            )
            for col, value in enumerate(values):
                self.neighbor_table.setItem(row, col, QTableWidgetItem(str(value)))
        if devices:
            self.neighbor_status.setText(
                f"الأجهزة المحفوظة من الذاكرة المحلية في هذه الجلسة: {len(devices)}."
            )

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
