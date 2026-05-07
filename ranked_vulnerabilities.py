import pandas as pd

df = pd.read_csv('openvas_results.csv')

df['CVSS'] = pd.to_numeric(df['CVSS'], errors='coerce').fillna(0)
df['QoD'] = pd.to_numeric(df['QoD'], errors='coerce').fillna(0)

def composite_risk_score(row):
    score = 0

    score += row['CVSS'] * 10

    port = row.get('Port', '')
    if pd.notnull(port) and str(port).strip() not in ['', 'nan', '0']:
        score += 20

    qod = row.get('QoD', 50)
    score += (qod / 100) * 15

    solution_urgency = {
        'WillNotFix':    15,   # vendor won't patch - must mitigate another way
        'NoneAvailable': 15,   # no fix at all yet
        'Mitigation':    10,   # workaround exists but no patch
        'VendorFix':      5,   # patch available — straightforward but still urgent
        'Workaround':     8,
    }

    score += solution_urgency.get(str(row.get('Solution Type', '')), 0)

    return round(score, 2)


df['Risk Score'] = df.apply(composite_risk_score, axis=1)
df = df.sort_values('Risk Score', ascending=False)

def assign_tier(score):
    if score >= 120:
        return 'P1 - Fix Immediately'
    elif score >= 90:
        return 'P2 - Fix This Sprint'
    elif score >= 70:
        return 'P3 - Fix This Quarter'
    else:
        return 'P4 - Track and Monitor'

df['Priority Tier'] = df['Risk Score'].apply(assign_tier)

output_cols = [
    'IP', 'Port', 'NVT Name', 'CVSS', 'Severity',
    'QoD', 'Solution Type', 'Risk Score', 'Priority Tier', 'Solution'
]
df[output_cols].to_csv('fix_first_ranked.csv', index=False)
print(df[output_cols].head(20).to_string())