"""Native Tk desktop scanner: no browser, web server, or embedded web engine."""
import argparse
from collections import Counter
import json
import logging
import os
from pathlib import Path
import queue
import tempfile
import threading
import tkinter as tk
import customtkinter as ctk
from PIL import Image
from tkinter import ttk, filedialog, messagebox
from app_paths import user_directory
from config_manager import ConfigurationManager
from database_manager import DatabaseManager
from export_manager import ExportManager
from report_generator import ReportGenerator
from logger import configure_logging
from main import run_scan
from native_rating import assessment, LEVELS
from scan_profiles import profile

COLORS={'Critical':'#ae365b','High':'#dc704f','Medium':'#d5a43d','Low':'#5392b7','Informational':'#a0afb8'}

BACKGROUND='#F4F7FA'
TEXT='#193B43'
ACCENT='#187E70'
ASSETS=Path(__file__).parent/'assets'

class NativeApplication:
    def __init__(self,root,folder):
        self.root,self.folder=root,Path(folder)
        self.folder.mkdir(parents=True,exist_ok=True)
        self.output=self.folder/'results';self.output.mkdir(exist_ok=True)
        configure_logging(self.output/'logs')
        self.config=ConfigurationManager(self.folder/'scanner.json')
        if not self.config.path.exists():
            self.config.save(ConfigurationManager(Path(__file__).parent/'config'/'scanner.json').load())
        self.settings=self.config.load();self.database=DatabaseManager(self.output/'scanner.db')
        self.events=queue.Queue();self.worker=None;self.cancel=threading.Event();self.scan=None;self.closing=False
        self.root.title('WVA · Web Vulnerability Analyzer');self.root.geometry('1280x900');self.root.minsize(1050,760)
        self.root.configure(fg_color=BACKGROUND)
        self.icon=tk.PhotoImage(file=str(ASSETS/'wva.png'))
        self.logo=ctk.CTkImage(light_image=Image.open(ASSETS/'wva.png'),size=(46,46))
        def set_icon():
            self.root.iconphoto(True,self.icon)
            if os.name=='nt':
                self.root.iconbitmap(str(ASSETS/'wva.ico'))
                try:
                    import ctypes
                    hwnd=ctypes.windll.user32.GetParent(self.root.winfo_id());corner=ctypes.c_int(2)
                    ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd,33,ctypes.byref(corner),ctypes.sizeof(corner))
                except Exception:pass
        set_icon();self.root.after(400,set_icon)
        style=ttk.Style(root);style.theme_use('clam');style.configure('.',font=('Segoe UI',10))
        style.configure('TFrame',background=BACKGROUND)
        style.configure('TLabel',background=BACKGROUND,foreground=TEXT)
        style.configure('Treeview',background='white',fieldbackground='white',foreground=TEXT,borderwidth=0,relief='flat',rowheight=34)
        style.configure('Treeview.Heading',font=('Segoe UI',10,'bold'),background='#EDF4F4',foreground='#5A777E',relief='flat',borderwidth=0,padding=9)
        style.map('Treeview',background=[('selected','#DCF2EC')],foreground=[('selected','#155D52')])
        style.layout('Treeview',[('Treeview.treearea',{'sticky':'nswe'})])
        shell=ctk.CTkFrame(root,fg_color=BACKGROUND,corner_radius=0);shell.pack(fill='both',expand=True,padx=24,pady=20)
        header=ctk.CTkFrame(shell,fg_color='transparent');header.pack(fill='x',pady=(0,18))
        ctk.CTkLabel(header,text='',image=self.logo).pack(side='left',padx=(0,12))
        title=ctk.CTkFrame(header,fg_color='transparent');title.pack(side='left')
        ctk.CTkLabel(title,text='Web Vulnerability Analyzer',font=('Segoe UI',19,'bold'),text_color=TEXT).pack(anchor='w')
        self.button(header,'Settings',self.open_settings,width=100).pack(side='right')
        form=ctk.CTkFrame(shell,fg_color='white',corner_radius=16);form.pack(fill='x',pady=(0,12))
        ctk.CTkLabel(form,text='Website',font=('Segoe UI',15,'bold'),text_color=TEXT).pack(anchor='w',padx=20,pady=(14,8))
        controls=ctk.CTkFrame(form,fg_color='transparent');controls.pack(fill='x',padx=20)
        self.target=tk.StringVar();self.url=ctk.CTkEntry(controls,textvariable=self.target,placeholder_text='https://example.com',height=44,corner_radius=10,fg_color='#F7FAFA',border_color='#E0E9EB',border_width=1,text_color=TEXT,font=('Segoe UI',12));self.url.pack(side='left',fill='x',expand=True)
        self.start=self.button(controls,'Test Website',self.start_scan,width=140,height=44,primary=True);self.start.pack(side='left',padx=10)
        self.stop=self.button(controls,'Stop Scan',self.stop_scan,width=115,height=44);self.stop.configure(state='disabled');self.stop.pack(side='left')
        self.add_context_menu(self.url)
        intensity_row=ctk.CTkFrame(form,fg_color='transparent');intensity_row.pack(fill='x',padx=20,pady=(16,14))
        self.intensity_value=tk.IntVar(value=self.settings.get('intensity',4))
        self.intensity_label=tk.StringVar()
        ctk.CTkLabel(intensity_row,text='Intensity',text_color=TEXT,font=('Segoe UI',11,'bold')).pack(side='left',padx=(0,18))
        self.intensity_slider=ctk.CTkSlider(intensity_row,from_=1,to=4,number_of_steps=3,width=220,height=18,
            progress_color=ACCENT,button_color=ACCENT,button_hover_color='#126556',fg_color='#DCE6E9',command=self.change_intensity)
        self.intensity_slider.set(self.intensity_value.get());self.intensity_slider.pack(side='left',padx=(0,20))
        ctk.CTkLabel(intensity_row,textvariable=self.intensity_label,text_color='#6D8190',font=('Segoe UI',11)).pack(side='left')
        self.change_intensity(self.intensity_value.get())
        self.stage=tk.StringVar(value='Ready')
        ctk.CTkLabel(shell,textvariable=self.stage,font=('Segoe UI',11),text_color='#607F86').pack(anchor='w')
        self.progress=ctk.CTkProgressBar(shell,height=5,corner_radius=3,fg_color='#E0EAEC',progress_color=ACCENT);self.progress.set(0);self.progress.pack(fill='x',pady=(1,12))
        self.charts=tk.Canvas(shell,height=170,bg=BACKGROUND,highlightthickness=0);self.charts.pack(fill='x');self.charts.bind('<Configure>',lambda event:self.draw_charts())
        actions=ctk.CTkFrame(shell,fg_color='transparent');actions.pack(fill='x',pady=(12,5))
        ctk.CTkLabel(actions,text='Results',font=('Segoe UI',16,'bold'),text_color=TEXT).pack(side='left')
        for format in ('JSON','CSV','HTML','PDF'):
            self.button(actions,format,lambda format=format:self.export(format.lower()),width=60,height=30).pack(side='right',padx=3)
        self.button(actions,'Score method',self.score_method,width=104,height=30).pack(side='right',padx=8)
        self.tabs=ctk.CTkTabview(shell,fg_color=BACKGROUND,corner_radius=12,segmented_button_fg_color='#E4EEEE',segmented_button_selected_color='#D8EEE8',segmented_button_selected_hover_color='#C5E3DA',segmented_button_unselected_color='#E4EEEE',segmented_button_unselected_hover_color='#CFDFDC',text_color=TEXT);self.tabs.pack(fill='both',expand=True)
        findings=self.tabs.add('Findings');coverage=self.tabs.add('Coverage');history=self.tabs.add('History')
        filters=ctk.CTkFrame(findings,fg_color='transparent');filters.pack(fill='x',pady=(0,10))
        self.severity=tk.StringVar(value='All risk levels');self.category=tk.StringVar(value='All categories')
        for variable,values in ((self.severity,['All risk levels',*LEVELS]),(self.category,['All categories'])):
            combo=ctk.CTkComboBox(filters,variable=variable,values=values,state='readonly',width=220,height=34,corner_radius=9,fg_color='white',border_color='#DFE8EA',border_width=1,button_color='#DFEAE8',button_hover_color='#C9DEDA',text_color=TEXT,command=lambda value:self.show_findings());combo.pack(side='left',padx=(0,10))
            if variable is self.category:self.category_combo=combo
        self.count=tk.StringVar();ctk.CTkLabel(filters,textvariable=self.count,text_color='#789097',font=('Segoe UI',10)).pack(side='left')
        panes=ttk.Panedwindow(findings,orient='horizontal');panes.pack(fill='both',expand=True)
        left=ttk.Frame(panes);right=ttk.Frame(panes);panes.add(left,weight=3);panes.add(right,weight=2)
        self.findings=self.make_tree(left,('Risk','Verification'),tree=True)
        self.findings.tag_configure('category',font=('Segoe UI',10,'bold'),foreground='#486E76')
        self.findings.column('#0',width=330,minwidth=150);self.findings.column('Risk',width=90);self.findings.column('Verification',width=120)
        self.findings.bind('<<TreeviewSelect>>',self.finding_details);self.detail=self.make_text(right)
        self.coverage=self.make_tree(coverage,('Check','Coverage','Findings'));self.coverage.bind('<<TreeviewSelect>>',self.coverage_details);self.notes=self.make_text(coverage,height=7)
        self.history=self.make_tree(history,('Date','Website','Status','Findings'));self.history.bind('<Double-1>',self.restore_scan)
        self.root.protocol('WM_DELETE_WINDOW',self.close);self.root.after(100,self.consume);self.refresh_history();self.draw_charts()

    @staticmethod
    def button(parent,text,command,width=100,height=36,primary=False):
        return ctk.CTkButton(parent,text=text,command=command,width=width,height=height,corner_radius=10,fg_color=ACCENT if primary else 'white',hover_color='#126556' if primary else '#E0EEEB',text_color='white' if primary else TEXT,border_width=0 if primary else 1,border_color='#DFE8E9',font=('Segoe UI',11,'bold') if primary else ('Segoe UI',11))

    def change_intensity(self,value):
        selected=profile(int(round(float(value))))
        self.intensity_value.set(selected['level'])
        self.intensity_label.set(selected['name']+'  ·  '+selected['description'])

    def add_context_menu(self,widget):
        target=getattr(widget,'_entry',getattr(widget,'_textbox',widget))
        menu=tk.Menu(self.root,tearoff=False,font=('Segoe UI',10))
        for label,event in (('Cut','<<Cut>>'),('Copy','<<Copy>>'),('Paste','<<Paste>>')):
            menu.add_command(label=label,command=lambda event=event:target.event_generate(event))
        menu.add_separator()
        def select_all():
            target.focus_set()
            if isinstance(target,tk.Text):target.tag_add('sel','1.0','end-1c')
            else:target.select_range(0,'end')
        menu.add_command(label='Select all',command=select_all)
        def popup(event):
            readonly=str(target.cget('state')) in ('disabled','readonly')
            menu.entryconfigure('Cut',state='disabled' if readonly else 'normal')
            menu.entryconfigure('Paste',state='disabled' if readonly else 'normal')
            try:
                target.focus_set();menu.tk_popup(event.x_root,event.y_root)
            finally:menu.grab_release()
            return 'break'
        target.bind('<Button-3>',popup)
        target.bind('<Shift-F10>',lambda event:popup(type('Event',(),{'x_root':target.winfo_rootx()+20,'y_root':target.winfo_rooty()+20})()))
        widget.context_menu=menu

    def make_tree(self,parent,columns,tree=False):
        frame=ctk.CTkFrame(parent,fg_color='white',corner_radius=12);frame.pack(fill='both',expand=True)
        view=ttk.Treeview(frame,columns=columns,show='tree headings' if tree else 'headings',selectmode='browse')
        for column in columns:view.heading(column,text=column);view.column(column,width=150,minwidth=65)
        if tree:view.heading('#0',text='Category / vulnerability')
        scroll=ctk.CTkScrollbar(frame,orientation='vertical',command=view.yview,width=12,fg_color='white',button_color='#CADADC',button_hover_color='#A2BCB7',corner_radius=6);scroll.pack(side='right',fill='y',padx=(0,5),pady=10)
        horizontal=ctk.CTkScrollbar(frame,orientation='horizontal',command=view.xview,height=12,fg_color='white',button_color='#CADADC',button_hover_color='#A2BCB7',corner_radius=6);horizontal.pack(side='bottom',fill='x',padx=10,pady=(0,5))
        view.configure(yscrollcommand=scroll.set,xscrollcommand=horizontal.set);view.pack(fill='both',expand=True,padx=10,pady=10)
        return view

    def make_text(self,parent,height=15):
        text=ctk.CTkTextbox(parent,wrap='word',height=max(130,height*17),font=('Segoe UI',11),fg_color='white',text_color=TEXT,corner_radius=12,border_width=0)
        text.configure(state='disabled');text.pack(fill='both',expand=True,padx=(8,0));self.add_context_menu(text);return text

    @staticmethod
    def write_text(widget,text):
        widget.configure(state='normal');widget.delete('1.0','end');widget.insert('end',text);widget.configure(state='disabled')

    def start_scan(self):
        if self.worker and self.worker.is_alive():return
        target=self.target.get().strip()
        if not target:messagebox.showinfo('Website required','Enter a website URL.',parent=self.root);return
        self.cancel=threading.Event();self.scan=None;self.start.configure(state='disabled');self.url.configure(state='disabled');self.intensity_slider.configure(state='disabled');self.stop.configure(state='normal')
        self.settings=self.config.save({**self.settings,'intensity':self.intensity_value.get()})
        self.draw_charts();settings=dict(self.settings)
        def work():
            try:
                scan,path=run_scan(target,active=True,time_based=True,thorough=True,output=str(self.output),cancel_event=self.cancel,
                    owner='native-desktop',progress=lambda stage,percent:self.events.put(('progress',(stage,percent))),**settings)
                self.events.put(('result',scan))
            except BaseException as error:
                logging.exception('Native scan failed');self.events.put(('error',str(error)))
        self.worker=threading.Thread(target=work,daemon=True);self.worker.start()

    def stop_scan(self):
        self.cancel.set();self.stop.configure(state='disabled');self.stage.set('Stopping…')

    def consume(self):
        try:
            while True:
                kind,value=self.events.get_nowait()
                if kind=='progress':
                    if not self.cancel.is_set():self.stage.set(value[0])
                    self.progress.set(value[1]/100)
                elif kind=='result':
                    self.display(value);self.start.configure(state='normal');self.url.configure(state='normal');self.intensity_slider.configure(state='normal');self.stop.configure(state='disabled');self.refresh_history()
                elif kind=='error':
                    self.stage.set('Scan failed: '+value);self.start.configure(state='normal');self.url.configure(state='normal');self.intensity_slider.configure(state='normal');self.stop.configure(state='disabled')
                    messagebox.showerror('Scan failed',value,parent=self.root)
        except queue.Empty:pass
        if self.closing and (not self.worker or not self.worker.is_alive()):self.root.destroy();return
        self.root.after(100,self.consume)

    def display(self,scan):
        self.scan=scan;self.stage.set(f"{scan.get('status','Unknown').capitalize()} · {scan.get('target','')}")
        self.severity.set('All risk levels');self.category.set('All categories')
        self.labels={f.get('category',f.get('detector','other')):scan.get('detector_catalog',{}).get(f.get('category',f.get('detector','other')),f.get('category','Other').replace('_',' ').title()) for f in scan.get('findings',[])}
        self.category_combo.configure(values=['All categories',*sorted(set(self.labels.values()))])
        self.show_findings();self.draw_charts();self.coverage.delete(*self.coverage.get_children())
        for key,label in scan.get('detector_catalog',{}).items():
            detector=scan.get('detectors',{}).get(key,{})
            state='Finished with errors' if scan.get('errors',{}).get(key) else detector.get('coverage','Not completed').replace('_',' ')
            self.coverage.insert('','end',iid=key,values=(label,state,len(detector.get('findings',[]))))
        summary='Technologies: '+', '.join(t.get('name','')+' '+(t.get('version') or '') for t in scan.get('technologies',[]))
        summary+='\n\n'+'\n'.join(scan.get('limitations',[]))
        if scan.get('errors'):summary+='\n\nErrors:\n'+json.dumps(scan['errors'],indent=2)
        self.write_text(self.notes,summary);self.write_text(self.detail,'Select a finding to view details.')

    def show_findings(self):
        self.findings.delete(*self.findings.get_children());self.visible={}
        findings=(self.scan or {}).get('findings',[]);groups={}
        for f in sorted(findings,key=lambda f:LEVELS.index(f.get('severity')) if f.get('severity') in LEVELS else 4):
            if self.severity.get()!='All risk levels' and f.get('severity')!=self.severity.get():continue
            key=f.get('category',f.get('detector','other'));label=self.labels.get(key,key) if hasattr(self,'labels') else key
            if self.category.get()!='All categories' and label!=self.category.get():continue
            if key not in groups:groups[key]=self.findings.insert('','end',text=label,open=True,tags=('category',))
            iid=self.findings.insert(groups[key],'end',text=f.get('title',f.get('vulnerability_type','Potential issue')),values=(f.get('severity','Informational'),f.get('verification_status','Not verified')),tags=(f.get('severity','Informational'),))
            self.visible[iid]=f
        self.count.set(f'{len(self.visible)} / {len(findings)} findings')

    def finding_details(self,event=None):
        selection=self.findings.selection();f=self.visible.get(selection[0]) if selection else None
        if not f:return
        sections=[f.get('title',f.get('vulnerability_type','Finding')),f"Risk: {f.get('severity')} · Confidence: {f.get('confidence')}\nPriority: {f.get('risk_score','Not scored')} / 10 (heuristic)",
            f"{f.get('method','GET')} {f.get('url','')}\nParameter: {f.get('parameter') or 'None'}",f"Verification: {f.get('verification_status','Not verified')}\n{f.get('verification_reason','')}",
            f.get('description',''), 'Impact\n'+f.get('impact','') if f.get('impact') else '', 'Recommended action\n'+f.get('recommendation',''),
            'Evidence\n'+('\n\n'.join(f.get('evidence_items',[])) or f.get('evidence',''))]
        self.write_text(self.detail,'\n\n'.join(section for section in sections if section))

    def coverage_details(self,event=None):
        selected=self.coverage.selection()
        if selected and self.scan:
            detector=self.scan.get('detectors',{}).get(selected[0],{})
            self.write_text(self.notes,'\n'.join(detector.get('notes',[]))+('\n\nErrors: '+json.dumps(detector['errors'],indent=2) if detector.get('errors') else ''))

    def draw_charts(self):
        c=self.charts;c.delete('all');w=c.winfo_width()
        if w<100:return
        def rounded(x1,y1,x2,y2,color,r=16):
            c.create_polygon(x1+r,y1,x2-r,y1,x2,y1,x2,y1+r,x2,y2-r,x2,y2,x2-r,y2,x1+r,y2,x1,y2,x1,y2-r,x1,y1+r,x1,y1,smooth=True,fill=color,outline='')
        if not self.scan:
            rounded(0,0,w,170,'white')
            c.create_text(w/2,68,text='Ready to assess',fill=TEXT,font=('Segoe UI',21,'bold'))
            c.create_text(w/2,104,text='Enter a website and choose your scan intensity.',fill='#789097',font=('Segoe UI',11))
            return
        gap=14;score_width=228;risk_width=334;risk_x=score_width+gap;category_x=risk_x+risk_width+gap
        rounded(0,0,score_width,170,'#173F44');rounded(risk_x,0,risk_x+risk_width,170,'white');rounded(category_x,0,w,170,'white')
        rating=assessment(self.scan)
        c.create_text(20,25,anchor='w',text='SECURITY SCORE',fill='#AACCC8',font=('Segoe UI',9,'bold'))
        c.create_text(20,77,anchor='w',text=f"{rating['score'] if rating['score'] is not None else '—'}",fill='white',font=('Segoe UI',35,'bold'))
        c.create_text(116,87,anchor='w',text='/ 100',fill='#AACCC8',font=('Segoe UI',12))
        c.create_text(score_width-30,78,text=rating['grade'],fill='white',font=('Segoe UI',31,'bold'))
        c.create_text(20,125,anchor='w',text='Provisional' if rating['provisional'] else 'Assessment complete',fill='#B4D4CF',font=('Segoe UI',10))
        intensity=self.scan.get('intensity',{}).get('name','Maximum')
        c.create_text(20,147,anchor='w',text=intensity+' intensity',fill='#B4D4CF',font=('Segoe UI',9))
        c.create_text(risk_x+18,25,anchor='w',text='FINDINGS BY RISK',fill=TEXT,font=('Segoe UI',9,'bold'))
        total=sum(rating['counts'].values());angle=90
        box=(risk_x+22,55,risk_x+116,149)
        c.create_oval(*box,outline='#E7EFF0',width=13,tags='risk_ring')
        for level,count in rating['counts'].items():
            if count and total:
                c.create_arc(*box,start=angle,extent=-360*count/total,style='arc',outline=COLORS[level],width=13,tags='risk_ring')
                angle-=360*count/total
        c.create_text(risk_x+69,102,text=str(total),fill=TEXT,font=('Segoe UI',24,'bold'))
        for i,level in enumerate(LEVELS):
            y=56+i*22
            c.create_rectangle(risk_x+146,y-4,risk_x+154,y+4,fill=COLORS[level],outline='')
            c.create_text(risk_x+166,y,anchor='w',text=level,fill='#607685',font=('Segoe UI',10))
            c.create_text(risk_x+risk_width-20,y,anchor='e',text=str(rating['counts'][level]),fill=TEXT,font=('Segoe UI',10,'bold'))
        c.create_text(category_x+18,25,anchor='w',text='CATEGORIES',fill=TEXT,font=('Segoe UI',9,'bold'))
        categories=Counter(self.labels.get(f.get('category'),f.get('category','Other')) for f in self.scan.get('findings',[]))
        rows=categories.most_common(4)
        if len(categories)>4:rows.append(('Other',sum(n for _,n in categories.most_common()[4:])))
        if not rows:c.create_text(category_x+18,83,anchor='w',text='No findings',fill='#789097',font=('Segoe UI',11))
        maximum=max([n for _,n in rows] or [1]);bar_width=max(10,w-category_x-36)
        available_chars=max(12,int(bar_width/7)-4)
        for i,(label,n) in enumerate(rows):
            y=52+i*22;label=label if len(label)<=available_chars else label[:available_chars-1]+'…'
            c.create_text(category_x+18,y,anchor='w',text=label,fill='#607685',font=('Segoe UI',9))
            c.create_text(w-18,y,anchor='e',text=str(n),fill=TEXT,font=('Segoe UI',9,'bold'))
            c.create_rectangle(category_x+18,y+8,category_x+18+bar_width*n/maximum,y+12,fill='#379887',outline='')

    def open_settings(self):
        dialog=ctk.CTkToplevel(self.root);dialog.title('WVA · Scan settings');dialog.resizable(False,False);dialog.configure(fg_color=BACKGROUND)
        dialog.after(400,lambda:dialog.iconbitmap(str(ASSETS/'wva.ico')) if os.name=='nt' else None)
        frame=ctk.CTkFrame(dialog,fg_color='white',corner_radius=16);frame.pack(fill='both',expand=True,padx=20,pady=20)
        ctk.CTkLabel(frame,text='Parallel workers',font=('Segoe UI',19,'bold'),text_color=TEXT).pack(anchor='w',padx=22,pady=(18,4))
        ctk.CTkLabel(frame,text='Concurrent discovery requests',font=('Segoe UI',11),text_color='#789097').pack(anchor='w',padx=22,pady=12)
        value=tk.StringVar(value=str(self.settings['crawl_workers']));entry=ctk.CTkEntry(frame,textvariable=value,width=100,height=38,corner_radius=9,border_width=1,border_color='#DFE8EA');entry.pack(anchor='w',padx=22);self.add_context_menu(entry)
        ctk.CTkLabel(frame,text='1–32 workers. Changes apply to the next scan.',font=('Segoe UI',10),text_color='#789097').pack(anchor='w',padx=22,pady=10)
        def save():
            try:self.settings=self.config.save({**self.settings,'crawl_workers':int(value.get())})
            except ValueError:messagebox.showerror('Invalid settings','Enter a whole number from 1 to 32.',parent=dialog);return
            dialog.destroy()
        self.button(frame,'Save settings',save,width=130,primary=True).pack(anchor='e',padx=22,pady=(4,20));dialog.transient(self.root);dialog.grab_set()

    def refresh_history(self):
        self.history.delete(*self.history.get_children())
        for scan in self.database.history():
            result=self.database.get_scan(scan['scan_id'])
            self.history.insert('','end',iid=scan['scan_id'],values=(scan.get('start_time') or '',scan['target_url'],scan['status'],len((result or {}).get('findings',[]))))

    def restore_scan(self,event=None):
        if self.worker and self.worker.is_alive():return
        selected=self.history.selection()
        if selected:
            result=self.database.get_scan(selected[0])
            if result:self.target.set(result['target']);self.display(result);self.tabs.set('Findings')

    def export(self,format):
        if not self.scan:messagebox.showinfo('No results','Complete a scan or open a saved assessment first.',parent=self.root);return
        destination=filedialog.asksaveasfilename(parent=self.root,title='Save '+format.upper()+' report',defaultextension='.'+format,filetypes=[(format.upper(),'*.'+format)],initialfile='scan-report.'+format)
        if not destination:return
        try:
            if format=='json':ExportManager().write_text(destination,json.dumps(self.scan,indent=2,ensure_ascii=False))
            elif format=='csv':ExportManager().write_text(destination,ExportManager().render_csv(self.scan))
            elif format=='html':ReportGenerator().generate_html(self.scan,destination)
            elif format=='pdf':ReportGenerator().generate_pdf(self.scan,destination)
        except Exception as error:messagebox.showerror('Export failed',str(error),parent=self.root)

    def score_method(self):
        messagebox.showinfo('Scoring','Start at 100. Severity penalties: critical 20, high 12, medium 4, low 1. Each penalty is multiplied by the square root of its finding count, so repeated issues have diminishing impact. Critical findings cap the score at 59; high findings cap it at 79.\n\nA 90+ · B 80+ · C 70+ · D 60+ · F below 60. Incomplete and lighter scans are provisional; failed or stopped scans are ungraded.\n\nAn automated assessment, not a guarantee of security.',parent=self.root)

    def close(self):
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno('Close application','Stop the scan, save collected results, and close?',parent=self.root):return
            self.closing=True;self.stop_scan()
        else:self.root.destroy()

def main(argv=None):
    parser=argparse.ArgumentParser(description='Web Vulnerability Analyzer')
    parser.add_argument('--smoke-test')
    parser.add_argument('--web',action='store_true')
    parser.add_argument('--web-smoke-test')
    parser.add_argument('--port',type=int,default=None)
    parser.add_argument('--open-browser',action='store_true')
    parser.add_argument('--stop-service',action='store_true')
    args=parser.parse_args(argv)
    if args.web_smoke_test:
        from web_service import smoke_test
        smoke_test(args.web_smoke_test)
        return
    if args.stop_service:
        from web_service import stop_service
        message=stop_service()
        if args.open_browser:messagebox.showinfo('WVA',message)
        else:print(message)
        return
    if args.web or args.port is not None:
        from web_service import run_web
        run_web(args.port if args.port is not None else 5000,args.open_browser)
        return
    ctk.set_appearance_mode('light');ctk.set_default_color_theme('green')
    if os.name=='nt':
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('WVA.Native.Scanner')
    root=ctk.CTk()
    if args.smoke_test:
        root.withdraw()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            app=NativeApplication(root,folder)
            fixture={'scan_id':'native-smoke','target':'http://localhost','status':'completed','crawl':{},'detector_catalog':{'security':'Security configuration'},'detectors':{'security':{'coverage':'completed','findings':[]}},'findings':[{'title':'Example finding','category':'security','severity':'Medium','url':'http://localhost','recommendation':'Fixture only','evidence':'Local test evidence'}]}
            from finding_manager import FindingManager
            from risk_manager import RiskManager
            fixture['findings']=FindingManager('native-smoke').collect({'security':{'findings':fixture['findings']}})
            RiskManager().assess(fixture['findings'])
            app.database.save_scan(fixture);app.display(fixture);app.refresh_history();root.update()
            assert len(app.visible)==1 and assessment(fixture)['grade']=='A'
            app.findings.selection_set(next(iter(app.visible)));app.finding_details();assert 'Local test evidence' in app.detail.get('1.0','end')
            assert len(app.history.get_children())==1
            assert ReportGenerator().generate_pdf(fixture,Path(folder)/'report.pdf').read_bytes().startswith(b'%PDF')
            # Exercise all bundled detectors without contacting an external site.
            import requests
            from unittest.mock import patch
            def fake_request(session,method,url,**kwargs):
                response=requests.Response();response.url=url;response.status_code=200;response.encoding='utf-8'
                response.headers['Content-Type']='text/html';response._content=b'<html><a href="/search?q=test">Search</a></html>'
                return response
            with patch.object(requests.Session,'request',fake_request):
                checked,path=run_scan('http://native-smoke.test',active=True,time_based=True,thorough=True,output=str(Path(folder)/'offline-check'),delay=0,max_pages=2,max_depth=1,pdf_reports=True)
            assert len(checked['detectors'])==27 and path.exists()
            Path(args.smoke_test).write_text(json.dumps({'passed':True,'checks':['native Tk window','score and charts','categorized findings','evidence details','history','PDF export','all 27 detector modules with simulated HTTP']}),encoding='utf-8')
            root.destroy()
            logging.shutdown()
        return
    folder=user_directory()
    try:NativeApplication(root,folder);root.mainloop()
    except Exception as error:
        logging.exception('Native application failed');messagebox.showerror('Application error',str(error),parent=root)

if __name__=='__main__':main()
