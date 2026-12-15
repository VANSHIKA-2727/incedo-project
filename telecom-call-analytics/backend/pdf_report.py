"""Human-readable PDF from verified C data and reviewed AI findings. No API calls."""
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
from ai.review import review_report
from ai.agent import PROVIDER_MESSAGES

DIMENSIONS = {'operator': 'Operators', 'city': 'Cities', 'tower': 'Tower groups',
              'network': 'Network technologies', 'reason': 'Recorded reasons',
              'hour': 'Hours of day', 'date': 'Dates', 'operator_city': 'Operator and city',
              'operator_network': 'Operator and network', 'tower_network': 'Tower and network',
              'reason_network': 'Reason and network'}
METRICS = {'observed_dropped': 'Recorded dropped incidents', 'observed_success': 'Recorded successful calls',
           'observed_failed': 'Recorded failed attempts', 'total_records': 'Accepted group records',
           'mean': 'Mean', 'minimum': 'Minimum', 'maximum': 'Maximum', 'value': '',
           'signal': 'reported signal', 'signal_reported_dbm': 'reported signal',
           'duration': 'recorded duration', 'before_drop': 'duration before drop',
           'duration_before_drop': 'duration before drop', 'incident_share': 'share of recorded incidents',
           'attempt_rates': 'eligible attempt rate', 'success': 'success', 'drop': 'drop', 'failure': 'failure',
           'counts': ''}


def group_name(snapshot):
    labels = snapshot.get('identity', {})
    return ', '.join(role.title() + ' ' + (value if role in ('date', 'hour') else value[-8:])
                     for role, value in labels.items()) or 'All accepted records'


def build_pdf(analysis, ai_report=None, display_name='Uploaded dataset'):
    """Return PDF bytes; fail closed if AI provenance differs from current C results."""
    overview = analysis.overview
    if ai_report:
        meta = ai_report['investigation_metadata']
        if (meta['dataset_id'] != overview['dataset_id'] or meta['dataset_type'] != overview['dataset_type'] or
                meta.get('source_origin') != overview['source_origin'] or
                meta.get('accepted_records') != overview['accepted_records'] or
                meta.get('provenance', {}).get('source_sha256') != analysis.store.provenance['source_sha256'] or
                meta.get('provenance', {}).get('c_report_sha256') != analysis.store.provenance['c_report_sha256']):
            raise ValueError('AI report belongs to a different analysis.')
        ai_report = review_report(ai_report)
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=44, leftMargin=44,
                            topMargin=54, bottomMargin=48, title='Telecom call analysis report',
                            author='Telecom Intelligence')
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='ReportTitle', fontName='Times-Bold', fontSize=27, leading=31,
                              textColor=colors.HexColor('#302E45'), spaceAfter=14))
    styles.add(ParagraphStyle(name='ReportBody', fontName='Helvetica', fontSize=9.3, leading=14,
                              textColor=colors.HexColor('#454153'), spaceAfter=8))
    styles.add(ParagraphStyle(name='ReportSmall', parent=styles['ReportBody'], fontSize=8, leading=11, spaceAfter=5))
    styles.add(ParagraphStyle(name='ReportHeading', fontName='Helvetica-Bold', fontSize=14, leading=18,
                              textColor=colors.HexColor('#6454C7'), spaceBefore=16, spaceAfter=8, keepWithNext=True))
    story = []
    def p(text, style='ReportBody'):
        return Paragraph(escape(str(text)), styles[style])
    def add(text, style='ReportBody'):
        story.append(p(text, style))
    def heading(text):
        add(text, 'ReportHeading')
    def table(headers, rows, widths):
        cells = [[p(cell, 'ReportSmall') for cell in row] for row in [headers] + rows]
        item = Table(cells, colWidths=widths, repeatRows=1, hAlign='LEFT')
        item.setStyle(TableStyle([
            ('BACKGROUND', (0,0),(-1,0),colors.HexColor('#EEEBF8')),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#FAF9FC')]),
            ('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),8),
            ('RIGHTPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),7),
            ('BOTTOMPADDING',(0,0),(-1,-1),5),
            ('LINEBELOW',(0,0),(-1,0),.5,colors.HexColor('#DAD5E9'))]))
        story.extend([item, Spacer(1,9)])
    def value(metric):
        return format(metric['value'], ',.4f').rstrip('0').rstrip('.') if metric['available'] else 'Unavailable'
    add('TELECOM INTELLIGENCE', 'ReportSmall')
    add('Call analysis & investigation', 'ReportTitle')
    add(display_name)
    add('This report explains the accepted call records, calculated patterns and any AI investigation. '
        'All numerical analytics come from the C engine. A verified number is not proof of a physical cause.')
    heading('1. Executive summary')
    counts = overview['counts']; stats = overview['import_statistics']
    add(f"The engine encountered {stats['total_rows']:,} data rows and accepted {overview['accepted_records']:,}. "
        f"It recorded {counts['observed_dropped']:,} dropped-call incidents. "
        f"Rejected records: {stats['invalid_records']:,}; records with warnings: {stats['warning_records']:,}.")
    add('The source is treated as ' + overview['dataset_type'].replace('_', ' ') + '. '
        + ('Complete attempted-call coverage was explicitly asserted and C marked rates eligible.' if overview['rates_eligible'] else
           'A complete attempted-call denominator is unavailable; actual drop, success and failure rates must not be inferred.'))
    add('Source origin: ' + overview['source_origin'].replace('_', ' ') + '. Synthetic or unverified uploads do not establish real network conditions.')
    heading('2. Data quality and scope')
    labels = {'total_rows': 'Rows encountered', 'valid_records': 'Accepted records', 'invalid_records': 'Rejected records',
              'malformed_records': 'Malformed CSV records', 'duplicate_ids': 'Duplicate identifiers',
              'missing_required_fields': 'Missing required fields', 'warning_records': 'Records with warnings', 'file_io_errors': 'File reading errors'}
    table(['Validation measure','Count'], [[labels[k],f'{v:,}'] for k,v in stats.items()], [345,162])
    add('Counters can overlap. Statistics describe accepted input records only, not all network calls or traffic exposure. '
        'No raw calling/called numbers are included. Group names below are masked identifiers.', 'ReportSmall')
    heading('3. Overall calculated results')
    attempted = overview['dataset_type'] == 'synthetic_attempts'
    rows = [['Accepted records', f"{overview['accepted_records']:,}"], ['Recorded dropped incidents', f"{counts['observed_dropped']:,}"],
            ['Recorded successful calls', str(counts['observed_success']) if attempted else 'Unavailable for incident-only source'],
            ['Recorded failed attempts', str(counts['observed_failed']) if attempted else 'Unavailable for incident-only source'],
            ['Mean reported signal (dBm)', value(overview['signal']['mean'])],
            ['Mean recorded duration (seconds)', value(overview['duration']['all_status_recorded']['mean'])]]
    rows += [[name.title()+' rate (%)', value(metric)] for name,metric in overview['attempt_rates'].items()]
    table(['Measure','Calculated value'], rows, [310,197])
    add('Incident share means a group\'s dropped records divided by all accepted dropped records. '
        'It is not a failure probability. Recorded duration includes the statuses in its named subset; '
        'mean dBm is an arithmetic mean, not mean linear radio power.', 'ReportSmall')
    heading('4. Signal and duration measurements')
    measures = [('Reported signal (dBm)',overview['signal'])] + [
        (label,overview['duration'][key]) for key,label in (
            ('all_status_recorded','All recorded durations (s)'),('before_drop','Duration before drop (s)'),
            ('successful_call','Successful-call duration (s)'),('failed_attempt_recorded','Failed-attempt duration (s)'))]
    table(['Measurement','Observations','Minimum','Mean','Maximum'],
          [[label,str(m['observations']),value(m['minimum']),value(m['mean']),value(m['maximum'])] for label,m in measures],
          [180,75,84,84,84])
    heading('5. Grouped and temporal patterns')
    add('The following tables show at most five groups per view, ranked by the C engine\'s recorded incident count. '
        'They are a readable summary, not an exhaustive export of every group. Separate tables must not be treated as joined data. '
        'Tower identity includes its operator and city. Missing time buckets have unknown coverage, not necessarily zero incidents.')
    for dimension in overview['dimensions']:
        groups = analysis.grouped(dimension,5)
        story.append(KeepTogether([p(DIMENSIONS.get(dimension,dimension),'Heading3'),
                                  p(f"Showing {len(groups)} of {overview['dimension_group_counts'][dimension]:,} observed groups.",'ReportSmall')]))
        if groups:
            table(['Group','Group records','Dropped incidents','Incident share (%)','Mean signal (dBm)'],
                  [[group_name(g),str(g['counts']['total_records']),str(g['counts']['observed_dropped']),
                    value(g['incident_share']),value(g['signal_reported_dbm']['mean'])] for g in groups],
                  [197,65,75,85,85])
        else:
            add('No contributing records in this view.')
    heading('6. AI investigation')
    if not ai_report:
        add('AI investigation has not been run for this dataset. This PDF contains calculated analytics only; no AI findings are invented.')
    else:
        meta = ai_report['investigation_metadata']
        add('Investigation status: '+meta['investigation_status']+'. Model: '+str(meta.get('model') or 'Not recorded')+'.')
        add(ai_report['executive_summary'])
        if meta['investigation_status'] in ('failed','partial'):
            code = meta.get('provider_error')
            add(PROVIDER_MESSAGES.get(code,'The workflow stopped before all proposed findings were verified. Only accepted observations follow.'))
        for finding in ai_report['findings']:
            heading(finding['finding_id'].replace('_',' ').title()+': '+finding['title'])
            for o in finding['observation']:
                snapshot=ai_report['evidence_snapshots'][o['evidence_id']]
                metric=' '.join(METRICS.get(k,k.replace('_',' ')) for k in o['metric_path']).strip()
                amount=str(o['value']) if o['available'] else 'Unavailable'
                add(group_name(snapshot)+': '+metric+' = '+amount+' '+o['unit']+'. '
                    'Group sample size: '+str(snapshot.get('counts',{}).get('total_records','Unavailable'))+'.')
                add('Evidence reference: '+o['evidence_id'],'ReportSmall')
            add('Physical cause: not established. '+finding.get('hypothesis_status','Unverified hypothesis.'))
            add('Model-proposed explanation: '+finding['possible_cause'])
            for label,key in (('Interpretation', 'interpretation_notes'),('Alternative hypotheses','alternative_explanations'),
                              ('Missing information','missing_information'),('Recommended actions','recommended_actions')):
                add(label+': '+(' '.join(finding.get(key,[])) or 'No additional evidence provided.'))
            for label,key in (('Supporting evidence','supporting_observations'),('Contradictory evidence','contradictory_observations')):
                refs=finding.get(key,[])
                add(label+': '+('; '.join(refs) if refs else 'Not available.'),'ReportSmall')
        if not ai_report['findings']:
            add('No verified AI findings are available. No physical root cause is confirmed.')
        heading('Investigation audit trail')
        for step in ai_report['investigation_trace']:
            add(step['tool'].replace('_',' ').capitalize()+': '+step['status'].replace('_',' ')+
                ' ('+step['origin'].replace('_',' ')+'). Evidence returned: '+str(len(step['evidence_ids']))+'.','ReportSmall')
    heading('7. What these results cannot establish')
    for note in analysis.limitations:
        add('- '+note)
    heading('8. Practical next steps')
    add('Validate recorded reason labels against operational logs. Obtain complete attempted-call counters before comparing '
        'failure rates. For any suspected coverage issue, collect location- and technology-specific radio measurements. '
        'Review alarms, utilization, handover events and time coverage before making a physical root-cause claim.')
    add('Values in overview tables are rounded for readability; checked AI observations retain their reported precision. '
        'Evidence is limited to this uploaded dataset. No statistical significance or confidence percentage is asserted.','ReportSmall')
    add('Source fingerprint: '+analysis.store.provenance['source_sha256'],'ReportSmall')
    def footer(canvas, document):
        canvas.setStrokeColor(colors.HexColor('#E4E0ED'));canvas.line(44,38,A4[0]-44,38)
        canvas.setFont('Helvetica',8);canvas.setFillColor(colors.HexColor('#777082'))
        canvas.drawString(44,26,'Telecom Intelligence | Evidence-based call analysis')
        canvas.drawRightString(A4[0]-44,26,'Page '+str(document.page))
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return buffer.getvalue()
