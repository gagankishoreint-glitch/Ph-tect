"""
Attachment Analyzer Module
==========================
Analyzes email attachments (PDF, Word, Excel, images, archives) for
phishing indicators: magic-byte type sniffing (renamed-file attacks),
macro/script patterns, embedded URLs, and QR codes hidden in PDFs or
images (quishing). No external API needed.
"""

MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024        # 10 MB decoded
MAX_ZIP_MEMBERS = 200
MAX_ZIP_UNCOMPRESSED = 50 * 1024 * 1024       # zip-bomb guard
MAX_MEMBER_READ = 5 * 1024 * 1024

_MAGIC = [
    (b'%PDF', 'pdf'),
    (b'PK\x03\x04', 'zip'),
    (b'MZ', 'pe-executable'),
    (b'\xd0\xcf\x11\xe0', 'ole-office'),
    (b'\x89PNG', 'png-image'),
    (b'\xff\xd8\xff', 'jpeg-image'),
    (b'GIF8', 'gif-image'),
    (b'Rar!', 'rar'),
    (b'7z\xbc\xaf\x27\x1c', '7z'),
    (b'\x7fELF', 'elf-executable'),
]

_EXT_EXPECTED = {
    '.pdf': {'pdf'}, '.docx': {'zip'}, '.xlsx': {'zip'}, '.pptx': {'zip'},
    '.zip': {'zip'}, '.doc': {'ole-office'}, '.xls': {'ole-office'}, '.ppt': {'ole-office'},
    '.png': {'png-image'}, '.jpg': {'jpeg-image'}, '.jpeg': {'jpeg-image'}, '.gif': {'gif-image'},
}
_EXECUTABLE_MAGIC = {'pe-executable', 'elf-executable'}


def sniff_file_type(file_bytes):
    for magic, label in _MAGIC:
        if file_bytes.startswith(magic):
            return label
    return 'unknown'

import os
import re
import zipfile
import hashlib
import base64
from io import BytesIO


# Dangerous file extensions
DANGEROUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.pif', '.scr', '.vbs', '.js',
    '.jar', '.ps1', '.psm1', '.reg', '.dll', '.msi', '.hta'
}

# Suspicious extensions (need content analysis)
SUSPICIOUS_EXTENSIONS = {
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.zip', '.rar', '.7z', '.iso', '.img'
}

# Macro indicators in Office documents
MACRO_PATTERNS = [
    b'vbaProject.bin',
    b'word/vbaProject',
    b'xl/vbaProject',
    b'AutoOpen',
    b'AutoExec',
    b'Auto_Open',
    b'Document_Open',
    b'Workbook_Open',
    b'Shell(',
    b'WScript.Shell',
    b'CreateObject',
    b'powershell',
    b'cmd.exe',
    b'base64',
    b'URLDownloadToFile',
    b'WinHttpRequest',
]

# Suspicious PDF patterns
PDF_PATTERNS = [
    b'/JavaScript',
    b'/JS',
    b'/Launch',
    b'/OpenAction',
    b'/AA',
    b'/EmbeddedFile',
    b'/RichMedia',
    b'/Flash',
    b'eval(',
    b'unescape(',
]

# Phishing keywords in document content
PHISHING_KEYWORDS = [
    'click here', 'verify your account', 'update your password',
    'suspended', 'unauthorized access', 'confirm your identity',
    'act now', 'limited time', 'click the link below',
    'enable macros', 'enable editing', 'enable content',
]


class AttachmentAnalyzer:

    def analyze_base64(self, filename, base64_data):
        """
        Analyze a base64-encoded attachment.
        This is what the API endpoint calls.
        """
        try:
            if not isinstance(base64_data, str) or len(base64_data) > int(MAX_ATTACHMENT_BYTES * 1.4) + 1024:
                return {'success': False, 'error': f'Attachment exceeds the {MAX_ATTACHMENT_BYTES // (1024*1024)} MB analysis limit'}
            # Decode base64
            if ',' in base64_data:
                base64_data = base64_data.split(',')[1]
            file_bytes = base64.b64decode(base64_data)
            return self.analyze_bytes(filename, file_bytes)
        except Exception as e:
            return {
                'success': False,
                'error': f'Could not decode attachment: {str(e)}'
            }

    def analyze_bytes(self, filename, file_bytes):
        """
        Analyze raw file bytes.
        """
        result = {
            'success': True,
            'filename': filename,
            'file_size': len(file_bytes),
            'file_size_kb': round(len(file_bytes) / 1024, 1),
            'extension': '',
            'risk_score': 0,
            'risk_level': 'LOW',
            'risk_factors': [],
            'is_dangerous': False,
            'has_macros': False,
            'has_scripts': False,
            'file_hash': hashlib.md5(file_bytes).hexdigest(),
            'sha256': hashlib.sha256(file_bytes).hexdigest(),
            'detected_type': sniff_file_type(file_bytes),
            'embedded_urls': [],
            'qr_codes': [],
            'summary': ''
        }

        # Get extension
        ext = os.path.splitext(filename)[1].lower()
        result['extension'] = ext

        # 1. Check for immediately dangerous extensions
        if ext in DANGEROUS_EXTENSIONS:
            result['risk_score'] = 100
            result['is_dangerous'] = True
            result['risk_factors'].append(
                f'Executable file type ({ext}) — never open attachments of this type'
            )

        if len(file_bytes) > MAX_ATTACHMENT_BYTES:
            return {'success': False, 'error': f'Attachment exceeds the {MAX_ATTACHMENT_BYTES // (1024*1024)} MB analysis limit'}

        # 1b. Magic-byte verification — renamed-file attacks (e.g. MZ named .pdf)
        detected = result['detected_type']
        expected = _EXT_EXPECTED.get(ext)
        if detected in _EXECUTABLE_MAGIC and ext not in DANGEROUS_EXTENSIONS:
            result['is_dangerous'] = True
            result['risk_score'] = max(result['risk_score'], 95)
            result['risk_factors'].append(
                f'File content is an executable ({detected}) disguised as "{ext or "no extension"}"')
        elif expected and detected != 'unknown' and detected not in expected:
            result['risk_score'] += 30
            result['risk_factors'].append(
                f'File extension ({ext}) does not match actual content type ({detected})')

        # 2. Check file size anomalies (only meaningful for suspicious types)
        if len(file_bytes) < 100 and ext in (DANGEROUS_EXTENSIONS | SUSPICIOUS_EXTENSIONS):
            result['risk_factors'].append('File is suspiciously small — may be a dropper')
            result['risk_score'] += 15

        # 3. Analyze by detected type (fall back to extension)
        effective = ext
        if detected == 'pdf':
            effective = '.pdf'
        elif detected == 'zip' and ext not in {'.docx', '.xlsx', '.pptx'}:
            effective = '.zip'
        if effective == '.pdf':
            self._analyze_pdf(file_bytes, result)
        elif effective in {'.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'}:
            self._analyze_office(file_bytes, result, effective)
        elif effective in {'.zip', '.rar', '.7z'}:
            self._analyze_archive(file_bytes, result)

        # 3b. Embedded URLs anywhere in the raw bytes / document XML
        self._extract_urls(file_bytes, result)

        # 3c. Quishing: QR codes inside PDFs / image attachments
        if effective == '.pdf' or detected.endswith('-image') or ext in {'.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp'}:
            self._scan_qr(file_bytes, result)

        # 4. Check filename for suspicious patterns
        self._check_filename(filename, result)

        # 5. Cap score and set risk level
        result['risk_score'] = min(result['risk_score'], 100)
        score = result['risk_score']

        if score >= 80:
            result['risk_level'] = 'CRITICAL'
            result['summary'] = 'This attachment is highly suspicious and should not be opened.'
        elif score >= 60:
            result['risk_level'] = 'HIGH'
            result['summary'] = 'This attachment has multiple risk indicators. Exercise extreme caution.'
        elif score >= 40:
            result['risk_level'] = 'MEDIUM'
            result['summary'] = 'This attachment has some suspicious characteristics. Verify the sender.'
        elif score >= 20:
            result['risk_level'] = 'LOW'
            result['summary'] = 'Minor concerns detected. The attachment appears mostly safe.'
        else:
            result['risk_level'] = 'SAFE'
            result['summary'] = 'No significant threats detected in this attachment.'

        return result

    def _extract_urls(self, file_bytes, result):
        text = file_bytes.decode('utf-8', errors='ignore')
        # Office XML stores some URLs entity-escaped; raw scan is sufficient for triage
        urls = []
        for u in re.findall(r'https?://[^\s<>"\'\)\]]{4,300}', text):
            u = u.rstrip('.,;')
            if u not in urls:
                urls.append(u)
            if len(urls) >= 20:
                break
        result['embedded_urls'] = urls
        if urls:
            try:
                from identity import analyze_identity
                worst = max((analyze_identity(u) for u in urls), key=lambda r: r['score'], default=None)
                if worst and worst['score'] >= 60:
                    result['risk_score'] = max(result['risk_score'], 70)
                    result['risk_factors'].append(
                        'Attachment contains a brand-impersonating link: ' + worst['signals'][0])
            except Exception:
                pass

    def _scan_qr(self, file_bytes, result):
        try:
            from qr_scanner import get_qr_scanner
            decoded = get_qr_scanner().decode_qr_from_bytes(file_bytes)
        except Exception:
            return
        if not decoded.get('success'):
            return
        for qr in decoded.get('results', []):
            result['qr_codes'].append(qr.get('data', '')[:500])
            risk = qr.get('analysis', {}).get('preliminary_risk', 'low')
            if risk == 'high':
                result['risk_score'] = max(result['risk_score'], 85)
                result['risk_factors'].append(
                    f'QR code in attachment points to a high-risk destination: {qr.get("data", "")[:80]}')
            elif risk == 'medium':
                result['risk_score'] = max(result['risk_score'], 55)
                result['risk_factors'].append(
                    f'QR code in attachment has suspicious indicators: {qr.get("data", "")[:80]}')
            else:
                result['risk_score'] += 15
                result['risk_factors'].append(
                    'Attachment contains a QR code — QR links bypass email link scanning (quishing risk)')

    def _analyze_pdf(self, file_bytes, result):
        """Analyze PDF for malicious patterns."""
        found_patterns = []

        for pattern in PDF_PATTERNS:
            if pattern in file_bytes:
                found_patterns.append(pattern.decode('utf-8', errors='ignore'))

        if '/JavaScript' in found_patterns or '/JS' in found_patterns:
            result['has_scripts'] = True
            result['risk_score'] += 40
            result['risk_factors'].append('PDF contains JavaScript — common in malicious PDFs')

        if '/Launch' in found_patterns:
            result['risk_score'] += 35
            result['risk_factors'].append('PDF contains Launch action — can execute system commands')

        if '/OpenAction' in found_patterns or '/AA' in found_patterns:
            result['risk_score'] += 20
            result['risk_factors'].append('PDF contains automatic action on open')

        if '/EmbeddedFile' in found_patterns:
            result['risk_score'] += 25
            result['risk_factors'].append('PDF contains embedded files')

        # Check for phishing keywords in PDF text
        text = file_bytes.decode('utf-8', errors='ignore').lower()
        for keyword in PHISHING_KEYWORDS:
            if keyword in text:
                result['risk_score'] += 10
                result['risk_factors'].append(f'Contains phishing phrase: "{keyword}"')
                break

    def _analyze_office(self, file_bytes, result, ext):
        """Analyze Office documents for macros and suspicious content."""
        # Modern Office files (.docx, .xlsx etc) are ZIP archives
        if ext in {'.docx', '.xlsx', '.pptx'}:
            try:
                with zipfile.ZipFile(BytesIO(file_bytes)) as zf:
                    filenames = zf.namelist()

                    # Check for VBA macro project
                    if any('vbaProject' in f for f in filenames):
                        result['has_macros'] = True
                        result['risk_score'] += 45
                        result['risk_factors'].append(
                            'Office document contains VBA macros — common attack vector'
                        )

                    # Read content (capped per member) and check for patterns
                    for fname in filenames[:MAX_ZIP_MEMBERS]:
                        try:
                            info = zf.getinfo(fname)
                            if info.file_size > MAX_MEMBER_READ:
                                continue
                            content = zf.read(fname)
                            for pattern in MACRO_PATTERNS:
                                if pattern in content:
                                    if pattern in {b'Shell(', b'WScript.Shell', b'CreateObject',
                                                   b'powershell', b'cmd.exe', b'URLDownloadToFile'}:
                                        result['risk_score'] += 30
                                        result['risk_factors'].append(
                                            f'Suspicious code pattern: {pattern.decode("utf-8", errors="ignore")}'
                                        )
                                        result['has_scripts'] = True
                        except Exception:
                            pass

                    # Check for external relationships (phone-home)
                    if any('external' in f.lower() for f in filenames):
                        result['risk_score'] += 20
                        result['risk_factors'].append(
                            'Document contains external references — may phone home on open'
                        )

            except zipfile.BadZipFile:
                # Old .doc/.xls binary format
                self._analyze_office_binary(file_bytes, result)

        else:
            # Old binary format
            self._analyze_office_binary(file_bytes, result)

    def _analyze_office_binary(self, file_bytes, result):
        """Analyze old-format binary Office files."""
        for pattern in MACRO_PATTERNS:
            if pattern in file_bytes:
                result['has_macros'] = True
                result['risk_score'] += 35
                result['risk_factors'].append(
                    'Binary Office file may contain macros'
                )
                break

    def _analyze_archive(self, file_bytes, result):
        """Analyze ZIP archives for dangerous contents."""
        try:
            with zipfile.ZipFile(BytesIO(file_bytes)) as zf:
                infos = zf.infolist()
                inner_files = [i.filename for i in infos]
                total_uncompressed = sum(i.file_size for i in infos)
                if len(infos) > MAX_ZIP_MEMBERS or total_uncompressed > MAX_ZIP_UNCOMPRESSED:
                    result['risk_score'] += 35
                    result['risk_factors'].append(
                        f'Archive is abnormally large when expanded ({len(infos)} files, '
                        f'{total_uncompressed // (1024*1024)} MB) — possible zip bomb; contents not fully inspected')
                    inner_files = inner_files[:MAX_ZIP_MEMBERS]

                # Check for dangerous files inside the archive
                for inner_file in inner_files:
                    inner_ext = os.path.splitext(inner_file)[1].lower()
                    if inner_ext in DANGEROUS_EXTENSIONS:
                        # An executable inside a ZIP is as dangerous as a bare one
                        result['risk_score'] = max(result['risk_score'] + 50, 85)
                        result['is_dangerous'] = True
                        result['risk_factors'].append(
                            f'Archive contains dangerous file: {inner_file}'
                        )

                # Check for double extensions (file.pdf.exe trick)
                for inner_file in inner_files:
                    parts = inner_file.split('.')
                    if len(parts) > 2:
                        last_ext = '.' + parts[-1].lower()
                        if last_ext in DANGEROUS_EXTENSIONS:
                            result['risk_score'] += 40
                            result['risk_factors'].append(
                                f'Double extension detected: {inner_file}'
                            )

        except (zipfile.BadZipFile, Exception):
            result['risk_factors'].append('Archive could not be read — may be corrupted or encrypted')
            result['risk_score'] += 15

    def _check_filename(self, filename, result):
        """Check filename for suspicious patterns."""
        name_lower = filename.lower()

        # Double extension trick
        parts = filename.split('.')
        if len(parts) > 2:
            second_last_ext = '.' + parts[-2].lower()
            if second_last_ext in SUSPICIOUS_EXTENSIONS:
                result['risk_score'] += 30
                result['risk_factors'].append(
                    f'Suspicious double extension: {filename}'
                )

        # Urgency in filename
        urgency_words = ['urgent', 'invoice', 'payment', 'account', 'verify',
                         'suspended', 'important', 'action_required', 'confirm']
        for word in urgency_words:
            if word in name_lower:
                result['risk_score'] += 10
                result['risk_factors'].append(
                    f'Suspicious filename contains "{word}"'
                )
                break

        # Very long filename
        if len(filename) > 100:
            result['risk_score'] += 10
            result['risk_factors'].append('Unusually long filename')


def get_attachment_analyzer():
    return AttachmentAnalyzer()
