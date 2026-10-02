from pathlib import Path
import os
from PIL import Image, ImageDraw, ImageFont
folder=Path(__file__).resolve().parents[1]/'assets'
folder.mkdir(exist_ok=True)
image=Image.new('RGBA',(1024,1024),(0,0,0,0));draw=ImageDraw.Draw(image)
draw.rounded_rectangle((32,32,992,992),radius=220,fill='#123E46')
draw.polygon([(512,132),(824,258),(782,690),(512,884),(242,690),(200,258)],fill='#1C5860')
draw.rounded_rectangle((356,198,668,230),radius=16,fill='#73DBC3')
font=ImageFont.truetype(str(Path(os.environ.get('WINDIR','C:/Windows'))/'Fonts'/'seguisb.ttf'),240)
box=draw.textbbox((0,0),'WVA',font=font);width=box[2]-box[0];height=box[3]-box[1]
draw.text(((1024-width)/2-box[0],(1024-height)/2-box[1]-5),'WVA',font=font,fill='#FFFFFF')
draw.line([(420,742),(487,801),(608,666)],fill='#73DBC3',width=31,joint='curve')
image=image.resize((512,512),Image.Resampling.LANCZOS)
image.save(folder/'wva.png')
image.save(folder/'wva.ico',sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
(folder/'wva.svg').write_text('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024"><rect x="32" y="32" width="960" height="960" rx="220" fill="#123E46"/><path d="M512 132 824 258 782 690 512 884 242 690 200 258Z" fill="#1C5860"/><rect x="356" y="198" width="312" height="32" rx="16" fill="#73DBC3"/><text x="512" y="588" text-anchor="middle" font-family="Segoe UI, sans-serif" font-weight="600" font-size="240" fill="white">WVA</text><path d="m420 742 67 59 121-135" fill="none" stroke="#73DBC3" stroke-width="31"/></svg>''',encoding='utf-8')
print('Created WVA PNG, editable SVG and seven-resolution Windows ICO.')

