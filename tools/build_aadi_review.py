"""Build local review documents; generated Word files stay outside Git."""
from pathlib import Path
import re
from docx import Document
from docx.shared import Inches, Pt
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'output' / 'documents'
OUT.mkdir(parents=True, exist_ok=True)

def plain(text):
    text = re.sub(r'\[([^]]+)\]\(([^)]+)\)', r'\1 (\2)', text)
    return text.replace('**', '').replace('`', '')

def build(source, name):
    doc = Document()
    section = doc.sections[0]
    section.top_margin = section.bottom_margin = Inches(.7)
    section.left_margin = section.right_margin = Inches(.8)
    normal = doc.styles['Normal']
    normal.font.name = 'Calibri'
    normal.font.size = Pt(10)
    normal.paragraph_format.space_after = Pt(6)
    section.header.paragraphs[0].text = 'COMP 3670    ML DDoS Detector    Technical review draft'
    footer = section.footer.paragraphs[0]
    footer.text = 'December 1 2026    Review pending    '
    field = OxmlElement('w:fldSimple'); field.set(qn('w:instr'), 'PAGE'); footer._p.append(field)
    lines = (ROOT/source).read_text(encoding='utf-8').splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line: i += 1; continue
        if line.startswith('```'):
            code=[]; i+=1
            while i<len(lines) and not lines[i].startswith('```'):
                code.append(lines[i]); i+=1
            if line == '```mermaid':
                pass  # The following Markdown image supplies the Word diagram.
            else:
                p=doc.add_paragraph('\n'.join(code)); p.style='No Spacing'
                for r in p.runs:r.font.name='Consolas';r.font.size=Pt(8)
            i+=1;continue
        if line.startswith('!['):
            match=re.match(r'!\[([^]]*)\]\(([^)]+)\)',line)
            if match:
                from PIL import Image
                image_path=(ROOT/source).parent/match[2]
                with Image.open(image_path) as im:
                    width,height=im.size
                scale=min(6.3/width,6.8/height)
                doc.add_picture(str(image_path),width=Inches(width*scale),height=Inches(height*scale))
                doc.add_paragraph(match[1],style='Caption')
            i+=1;continue
        if line.startswith('|'):
            rows=[]
            while i<len(lines) and lines[i].strip().startswith('|'):
                cells=[plain(x.strip()) for x in lines[i].strip().strip('|').split('|')]
                if not all(re.fullmatch(r'[:\- ]+',c) for c in cells):rows.append(cells)
                i+=1
            table=doc.add_table(rows=0,cols=len(rows[0]));table.style='Light Shading Accent 1'
            for row in rows:
                cells=table.add_row().cells
                trpr=cells[0]._tc.getparent().get_or_add_trPr()
                trpr.append(OxmlElement('w:cantSplit'))
                for j,value in enumerate(row):cells[j].text=value
            table.rows[0]._tr.get_or_add_trPr().append(OxmlElement('w:tblHeader'))
            continue
        if line.startswith('#'):
            level=len(line)-len(line.lstrip('#')); title=plain(line.lstrip('#').strip())
            title=re.sub(r'[^\w\s]',' ',title)
            doc.add_paragraph(title,style='Title' if level==1 else f'Heading {min(level-1,3)}')
            i+=1;continue
        if line.startswith('- '):doc.add_paragraph(plain(line[2:]),style='List Bullet');i+=1;continue
        if re.match(r'^\d+\. ',line):
            doc.add_paragraph(plain(line));i+=1;continue
        para=[line];i+=1
        while i<len(lines) and lines[i].strip() and not lines[i].startswith(('#','|','```','![','- ')) and not re.match(r'^\d+\. ',lines[i]):
            para.append(lines[i].strip());i+=1
        doc.add_paragraph(plain(' '.join(para)))
    path=OUT/name;doc.save(path);print(path)

if __name__=='__main__':
    from PIL import Image, ImageDraw, ImageFont
    image=Image.new('RGB',(1500,580),'white'); draw=ImageDraw.Draw(image)
    font=ImageFont.truetype('C:/Windows/Fonts/arial.ttf',27)
    labels=['Capture or PCAP','Shared windows','Aggregate model','API and dashboard']
    for n,text in enumerate(labels):
        x=30+n*370;draw.rectangle((x,70,x+330,190),fill='#e5f1f3',outline='#183a47',width=3);draw.text((x+15,110),text,font=font,fill='#183a47')
        if n<3:draw.line((x+330,130,x+365,130),fill='#183a47',width=4)
    draw.text((45,290),'Separate source rules and nftables lifecycle',font=font,fill='#183a47')
    draw.text((45,350),'Automatic policy and integrated acceptance remain pending',font=font,fill='#9a4b20')
    draw.text((45,440),'Aggregate score does not identify an attacker',font=font,fill='#183a47')
    image.save(ROOT/'docs/figures/aadi-architecture.png')
    build(Path('docs/project-report-draft.md'),'ML-DDoS-Detector-report-review.docx')
    build(Path('docs/setup-user-guide.md'),'ML-DDoS-Detector-user-guide-review.docx')
