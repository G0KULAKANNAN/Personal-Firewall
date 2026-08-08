"""
===============================================================================
FILE: exporter.py
PURPOSE: Log Report Exporter for CSV and PDF Document Generation.
===============================================================================
This module exports firewall traffic logs and audit records:
- CSV Export: Standard tabular data format for spreadsheet analysis
- PDF Export: Formatted security audit report with headers and metadata
===============================================================================
"""

import csv
import os
from datetime import datetime
from config import EXPORTS_DIR

# Check for ReportLab PDF library availability
TRY_REPORTLAB = True
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
except ImportError:
    TRY_REPORTLAB = False


class LogExporter:
    """Exporter engine producing CSV and PDF reports from log query results."""

    @staticmethod
    def export_to_csv(logs_data: list, output_filepath: str = None) -> str:
        """
        Export log list to CSV file.
        Returns the absolute output filepath.
        """
        if not output_filepath:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_filepath = str(EXPORTS_DIR / f"firewall_logs_{timestamp}.csv")

        fieldnames = [
            "id", "timestamp", "src_ip", "src_port",
            "dst_ip", "dst_port", "protocol", "packet_size",
            "action", "reason", "direction"
        ]

        with open(output_filepath, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in logs_data:
                # Ensure all key fields exist
                clean_row = {k: row.get(k, "") for k in fieldnames}
                writer.writerow(clean_row)

        return output_filepath

    @staticmethod
    def export_to_pdf(logs_data: list, output_filepath: str = None) -> str:
        """
        Export log list to formatted PDF document.
        Uses ReportLab if installed; falls back to text formatted report if missing.
        """
        if not output_filepath:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_filepath = str(EXPORTS_DIR / f"firewall_audit_report_{timestamp}.pdf")

        if TRY_REPORTLAB:
            return LogExporter._generate_reportlab_pdf(logs_data, output_filepath)
        else:
            return LogExporter._generate_fallback_pdf(logs_data, output_filepath)

    @staticmethod
    def _generate_reportlab_pdf(logs_data: list, output_filepath: str) -> str:
        """Generate PDF using ReportLab layout engine."""
        doc = SimpleDocTemplate(
            output_filepath,
            pagesize=letter,
            rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30
        )
        styles = getSampleStyleSheet()
        
        # Cyber Theme Styles
        title_style = ParagraphStyle(
            'CyberTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=20,
            textColor=colors.HexColor('#00f3ff'),
            spaceAfter=10
        )
        
        sub_style = ParagraphStyle(
            'CyberSub',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            textColor=colors.HexColor('#55647b'),
            spaceAfter=20
        )

        elements = []
        elements.append(Paragraph("Personal Firewall Security Audit Report", title_style))
        elements.append(Paragraph(f"Generated On: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Total Events: {len(logs_data)}", sub_style))
        elements.append(Spacer(1, 10))

        # Table Header
        table_data = [["ID", "Time", "Source", "Destination", "Proto", "Action", "Reason"]]

        # Truncate for report readability
        for row in logs_data[:200]:
            src = f"{row.get('src_ip')}:{row.get('src_port')}"
            dst = f"{row.get('dst_ip')}:{row.get('dst_port')}"
            time_str = str(row.get('timestamp'))[-8:]  # Show HH:MM:SS
            table_data.append([
                str(row.get('id')),
                time_str,
                src,
                dst,
                str(row.get('protocol')),
                str(row.get('action')),
                str(row.get('reason'))[:25]
            ])

        # Table Styling
        t = Table(table_data, colWidths=[30, 60, 110, 110, 50, 60, 130])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#161b2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#00f3ff')),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#0d0f18')),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.HexColor('#ffffff')),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#2a3b5c')),
        ]))

        elements.append(t)
        doc.build(elements)
        return output_filepath

    @staticmethod
    def _generate_fallback_pdf(logs_data: list, output_filepath: str) -> str:
        """Fallback text-formatted log export if ReportLab is not available."""
        txt_path = output_filepath.replace(".pdf", ".txt")
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("=================================================================\n")
            f.write("PERSONAL FIREWALL AUDIT REPORT\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=================================================================\n\n")
            for row in logs_data:
                f.write(f"[{row.get('timestamp')}] {row.get('action'):<7} {row.get('protocol'):<5} | "
                        f"{row.get('src_ip')}:{row.get('src_port')} -> {row.get('dst_ip')}:{row.get('dst_port')} | "
                        f"Reason: {row.get('reason')}\n")
        return txt_path
