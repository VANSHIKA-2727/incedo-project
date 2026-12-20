"""Bounded Plotly rendering; statistics and measurement validity come from the backend."""
from backend import analytics as a
from backend.preprocessing import parse_timestamp

COLORS=['#2563EB','#0D9488','#D97706','#7C3AED']

def time_chart(rows,metrics,title,unit,event=None,thresholds=(),provisional=False):
    import plotly.graph_objects as go
    rows=rows[-2000:];figure=go.Figure();any_valid=False
    for index,metric in enumerate(metrics):
        x=[];y=[];previous=None
        for row in rows:
            value=row.get(metric) if provisional else a.valid_value(row,metric)
            current=parse_timestamp(row['timestamp_utc'])
            if previous is not None and (row.get('interval_status') in ('sampling_gap','first_sample','out_of_order_timestamp','invalid_sample_order','invalid_elapsed_time') or (current and (current-previous).total_seconds()>60)):
                x.append(row['timestamp_utc']);y.append(None)
            previous=current
            x.append(row.get('probe_timestamp_utc') or row['timestamp_utc'] if metric.startswith('probe_') else row['timestamp_utc']);y.append(value)
            any_valid=any_valid or value is not None
        figure.add_trace(go.Scatter(x=x,y=y,name=metric.replace('_',' ').title(),mode='lines+markers',line={'color':COLORS[index%len(COLORS)],'width':2},marker={'size':4},connectgaps=False,hovertemplate='%{x}<br>%{y:.4g} '+unit+'<extra>%{fullData.name}</extra>'))
    if not any_valid:return None
    if event:
        start,end=event['start_timestamp_utc'],event['last_abnormal_timestamp_utc']
        if start==end:figure.add_shape(type='line',x0=start,x1=end,y0=0,y1=1,yref='paper',line={'color':'#DC2626','dash':'dot'})
        else:figure.add_vrect(x0=start,x1=end,fillcolor='#DC2626',opacity=.10,line_width=0)
    for value in thresholds:figure.add_hline(y=value,line_dash='dot',line_color='#D97706')
    figure.update_layout(title={'text':title,'font':{'size':18}},height=340,margin={'l':15,'r':15,'t':50,'b':65},paper_bgcolor='#FFFFFF',plot_bgcolor='#FFFFFF',font={'family':'Arial, sans-serif','size':13,'color':'#0F172A'},legend={'orientation':'h','y':-.22,'yanchor':'top','x':0},hovermode='x unified',yaxis={'title':unit,'rangemode':'tozero','gridcolor':'#E2E8F0'},xaxis={'title':None,'gridcolor':'#F1F5F9'})
    return figure


def correlation_chart(rows,relationship):
    import plotly.graph_objects as go
    if relationship.get('coefficient') is None:return None
    left,right=relationship['metrics'];points=[]
    for row in rows:
        x,y=a.valid_value(row,left),a.valid_value(row,right)
        if 'probe_' in left+right and row.get('probe_timestamp_utc') and parse_timestamp(row['probe_timestamp_utc'])!=row['_stamp']:continue
        if x is not None and y is not None:points.append((x,y,row['timestamp_utc']))
    if not points:return None
    points=points[-2000:]
    figure=go.Figure(go.Scatter(x=[p[0] for p in points],y=[p[1] for p in points],text=[p[2] for p in points],mode='markers',marker={'color':'#2563EB','size':6},hovertemplate='%{text}<br>%{x:.4g}, %{y:.4g}<extra></extra>'))
    figure.update_layout(height=310,margin={'l':15,'r':15,'t':20,'b':20},paper_bgcolor='#FFFFFF',plot_bgcolor='#FFFFFF',font={'size':13,'color':'#0F172A'},xaxis={'title':left.replace('_',' ')+' ('+a.UNITS[left]+')','gridcolor':'#E2E8F0'},yaxis={'title':right.replace('_',' ')+' ('+a.UNITS[right]+')','gridcolor':'#E2E8F0'})
    return figure
