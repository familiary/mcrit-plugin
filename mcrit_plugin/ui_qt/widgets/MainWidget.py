import json

import mcrit_plugin.ui_qt.QtShim as QtShim
from mcrit_plugin.core.config import same_server
from mcrit_plugin.ui_qt.widgets.ConnectionSettingsDialog import ConnectionSettingsDialog
from mcrit_plugin.ui_qt.widgets.ResultChooserDialog import ResultChooserDialog
from mcrit_plugin.ui_qt.widgets.SmdaInfoDialog import SmdaInfoDialog
from mcrit_plugin.ui_qt.widgets.YaraStringBuilderDialog import YaraStringBuilderDialog

QMainWindow = QtShim.get_QMainWindow()


class MainWidget(QMainWindow):
    def __init__(self, parent):
        self.cc = parent.cc
        self.cc.QMainWindow.__init__(self)
        print("[|] loading MainWidget")
        self.parent = parent
        self.name = "Main"
        self.icon = self.cc.QIcon(self.parent.config.ICON_FILE_PATH + "mcrit.png")
        self.tabs = None
        self._building = False
        self.tabbed_widgets = [
            self.parent.block_match_widget,
            self.parent.function_match_widget,
            self.parent.function_widget,
            self.parent.sample_widget,
        ]
        self.central_widget = self.cc.QWidget()
        self.setCentralWidget(self.central_widget)
        self.SmdaInfoDialog = SmdaInfoDialog
        self.ConnectionSettingsDialog = ConnectionSettingsDialog
        self.ResultChooserDialog = ResultChooserDialog
        self.YaraStringBuilderDialog = YaraStringBuilderDialog
        self._watchedSettingsWidget = None
        self._reportedWaitingServer = None
        self._createGui()
        self.parent.mcrit_interface.checkConnection(async_=True)

    def _createGui(self):
        """
        Setup function for the full GUI of this widget.
        """
        # create the main toolbar
        self._createToolbar()
        # layout and fill the widget
        self.tabs = self.cc.QTabWidget()
        self.tabs.setTabsClosable(False)
        for widget in self.tabbed_widgets:
            index = self.tabs.addTab(widget, widget.name)
            # a narrow dock cuts the titles short
            self.tabs.setTabToolTip(index, widget.name)
        layout = self.cc.QVBoxLayout()
        self.splitter = self.cc.QSplitter(self.cc.QtCore.Qt.Vertical)
        q_clean_style = self.cc.QStyleFactory.create("Plastique")
        self.splitter.setStyle(q_clean_style)
        self.splitter.addWidget(self.parent.local_widget)
        self.splitter.addWidget(self.tabs)
        self.splitter.setStretchFactor(1, 10)
        layout.addWidget(self.splitter)
        self.central_widget.setLayout(layout)
        self.setTabFocus(self.parent.sample_widget.name)
        self._applyIconTint()

    def _createToolbar(self):
        """
        Creates the toolbar, containing buttons to control the widget.
        """
        # TODO for MCRIT 1.0.0 release, we hide the other buttons until they are properly developed
        self.toolbar = self.addToolBar(self.cc.backend.plugin_name + " Toolbar")
        # the hosts' styles pick different sizes; 24 is the icons' design size
        self.toolbar.setIconSize(self.cc.QtCore.QSize(24, 24))
        self._createParseSmdaAction()
        self.toolbar.addAction(self.parseSmdaAction)
        self._createUploadSmdaAction()
        self.toolbar.addAction(self.uploadSmdaAction)
        self._createGetMatchResultAction()
        self.toolbar.addAction(self.getMatchResultAction)
        self._createExportSmdaAction()
        self.toolbar.addAction(self.exportSmdaAction)
        self._createBuildYaraStringAction()
        self.toolbar.addAction(self.buildYaraStringAction)
        self._createSettingsAction()
        self.toolbar.addAction(self.settingsAction)
        self.toolbar.widgetForAction(self.settingsAction).setToolButtonStyle(
            self.cc.QtCore.Qt.ToolButtonTextBesideIcon
        )
        self._toolbarIconFiles = [
            (self.parseSmdaAction, "fingerprint_scan.png"),
            (self.uploadSmdaAction, "cloud-upload.png"),
            (self.getMatchResultAction, "satellite_dish.png"),
            (self.exportSmdaAction, "export.png"),
            (self.buildYaraStringAction, "yara.png"),
            (self.settingsAction, "settings.png"),
        ]

    def changeEvent(self, event):
        QMainWindow.changeEvent(self, event)
        # a theme switch while the plugin is open changes the text color the icons are drawn in
        event_types = (self.cc.QtCore.QEvent.PaletteChange, self.cc.QtCore.QEvent.StyleChange)
        if event.type() in event_types and getattr(self, "tabs", None) is not None:
            self._applyIconTint()

    def _applyIconTint(self):
        for action, filename in self._toolbarIconFiles:
            action.setIcon(self._toolbarIcon(filename))
        for index, widget in enumerate(self.tabbed_widgets):
            self.tabs.setTabIcon(index, self._themedIcon(widget.icon.pixmap(48, 48)))

    def _toolbarIcon(self, filename):
        return self._themedIcon(self.cc.QtGui.QPixmap(self.parent.config.ICON_FILE_PATH + filename))

    def _themedIcon(self, pixmap):
        """The black glyph in the theme's text color; Qt derives a dimmed disabled state from it,
        so the icons stay visible on dark themes."""
        painter = self.cc.QPainter(pixmap)
        painter.setCompositionMode(self.cc.QPainter.CompositionMode_SourceIn)
        painter.fillRect(pixmap.rect(), self.palette().color(self.cc.QPalette.WindowText))
        painter.end()
        return self.cc.QIcon(pixmap)

    def _createParseSmdaAction(self):
        """
        Create an action for parsing the IDB into a SMDA report.
        """
        self.parseSmdaAction = self.cc.QAction(
            "Convert this database to a SMDA report which can then be used to query MCRIT.",
            self,
        )
        self.parseSmdaAction.triggered.connect(self._onConvertSmdaButtonClicked)

    def _createUploadSmdaAction(self):
        """
        Create an action for uploading the parsed SMDA report to the server.
        TODO: will require addition of some more meta data.
        """
        self.uploadSmdaAction = self.cc.QAction(
            "Reparse and upload the SMDA report to the MCRIT server.",
            self,
        )
        self.uploadSmdaAction.setEnabled(False)
        self.uploadSmdaAction.triggered.connect(self._onUploadSmdaButtonClicked)

    def _createGetMatchResultAction(self):
        """
        Create an action for requesting a MatchReport for the given remote sample
        """
        self.getMatchResultAction = self.cc.QAction(
            "Request the MatchResult for the uploaded sample.",
            self,
        )
        self.getMatchResultAction.setEnabled(False)
        self.getMatchResultAction.triggered.connect(self._onGetMatchResultButtonClicked)

    def _createExportSmdaAction(self):
        """
        Create an action for exporting the parsed SMDA report into json/smda format.
        """
        self.exportSmdaAction = self.cc.QAction(
            "Export the SMDA report to local disk.",
            self,
        )
        self.exportSmdaAction.setEnabled(False)
        self.exportSmdaAction.triggered.connect(self._onExportSmdaButtonClicked)

    def _createBuildYaraStringAction(self):
        """
        Create an action for building a YARA string from the current selection.
        """
        self.buildYaraStringAction = self.cc.QAction(
            "Build a YARA string from the current selection.",
            self,
        )
        self.buildYaraStringAction.setEnabled(False)
        self.buildYaraStringAction.triggered.connect(self._onBuildYaraStringButtonClicked)

    def _createSettingsAction(self):
        """
        Create an action for opening the plugin settings.
        """
        self.settingsAction = self.cc.QAction("Settings", self)
        self.settingsAction.setToolTip("Set the MCRIT server, API token and other plugin settings.")
        self.settingsAction.triggered.connect(self._onSettingsButtonClicked)

    def _onSettingsButtonClicked(self):
        widget = self.cc.backend.open_settings(self.parent.config)
        if widget is None:
            dialog = self.ConnectionSettingsDialog(self, self.parent.config)
            if dialog.exec_():
                try:
                    self.cc.backend.save_settings(dialog.changedValues())
                except Exception as exc:
                    # the keys written before the failure are in the store all the same
                    waiting_server = self._reloadSettings(recheck=True)
                    message = "Saving the MCRIT settings failed: %s" % exc
                    if waiting_server is not None:
                        self._reportedWaitingServer = waiting_server
                        message += " The new server was saved before that. " + (
                            self._waitingServerNote(waiting_server)
                        )
                    self.cc.backend.show_warning(message)
                    return
                self._reportWaitingServer(self._reloadSettings(recheck=True), always=True)
            return
        if widget is True:
            self.parent.local_widget.updateActivityInfo(
                "Settings opened; %s after changing the connection." % self.cc.backend.reopen_hint
            )
            return
        if widget is not self._watchedSettingsWidget:
            self._watchedSettingsWidget = widget
            widget.destroyed.connect(self._onSettingsClosed)

    def _onSettingsClosed(self):
        self._watchedSettingsWidget = None
        waiting_server = self._reloadSettings()
        # not modal from inside the destroyed signal of the closing settings window
        self.cc.QtCore.QTimer.singleShot(0, lambda: self._reportWaitingServer(waiting_server))

    def _reloadSettings(self, recheck=False):
        interface = self.parent.mcrit_interface
        server = interface.server
        waiting_server = interface.reloadSettings(recheck=recheck)
        report = self.parent.local_smda_report
        if report is not None and not same_server(interface.server, server):
            # the sample the old server did not know may be on the new one
            self.cc.backend.run_request(
                "MCRIT: looking up the converted sample",
                lambda: interface.querySampleSha256(report.sha256),
                lambda _result: self._onSampleLookedUpAgain(report),
            )
        return waiting_server

    def _onSampleLookedUpAgain(self, report):
        if self.parent.remote_sample_entry is not None:
            self._applyConvertedReport(report)

    def _reportWaitingServer(self, waiting_server, always=False):
        """Warn once per waiting server when a settings window closes, every time after the form."""
        if waiting_server is None:
            self._reportedWaitingServer = None
            return
        if not always and waiting_server == self._reportedWaitingServer:
            return
        self._reportedWaitingServer = waiting_server
        self.cc.backend.show_warning(
            "The new settings are saved. " + self._waitingServerNote(waiting_server)
        )

    def _waitingServerNote(self, waiting_server):
        return "MCRIT keeps using %s for the results it already has; %s to switch to %s." % (
            self.parent.mcrit_interface.server,
            self.cc.backend.reopen_hint,
            waiting_server,
        )

    def getLocalSmdaReport(self):
        local_report = None
        if self.parent.config.USE_SMDA_FOR_ANALYSIS:
            local_report = self.parent.mcrit_interface.convertToSmdaUsingSmda()
            if local_report is not None:
                self._printFunctionSetDifference(local_report)
        if local_report is None:
            local_report = self.parent.mcrit_interface.convertToSmda()
        if local_report is not None:
            local_report.sha256 = self.cc.backend.get_input_sha256()
            local_report.filename = self.cc.backend.get_input_filename()
            local_report.buffer_size = self.cc.backend.get_input_size()
            local_report.smda_version = "%s v%s via SMDA %s" % (
                self.cc.backend.plugin_name,
                self.parent.config.VERSION,
                local_report.smda_version,
            )
            # if yes, use information from it
            if self.parent.remote_sample_entry is not None:
                local_report.family = self.parent.remote_sample_entry.family
                local_report.version = self.parent.remote_sample_entry.version
                local_report.is_library = self.parent.remote_sample_entry.is_library
        return local_report

    def _onBuildYaraStringButtonClicked(self):
        selection_start, selection_end = self.cc.backend.get_selection()
        has_selection = (
            selection_start is not None
            and selection_end is not None
            and selection_start != selection_end
        )

        # fetch instruction, block, and function information based on current cursor position
        current_ea = self.cc.backend.get_cursor_address()
        current_function = self.parent.local_smda_report.findFunctionByContainedAddress(current_ea)
        current_block = self.parent.local_smda_report.findBlockByContainedAddress(current_ea)

        # for sequences of instructions, we need to emulate the procedure from SmdaFunction
        # this will allow us to correlate the individual escaped instructions with their disassembly representation
        selected_ins_sequence = []
        if has_selection:
            for smda_function in self.parent.local_smda_report.getFunctions():
                for smda_instruction in smda_function.getInstructions():
                    if (
                        smda_instruction.offset >= selection_start
                        and smda_instruction.offset < selection_end
                    ):
                        selected_ins_sequence.append(smda_instruction)
            selected_ins_sequence.sort(key=lambda ins: ins.offset)
        else:
            # If no selection, use single instruction at cursor
            for smda_function in self.parent.local_smda_report.getFunctions():
                for smda_instruction in smda_function.getInstructions():
                    if smda_instruction.offset == current_ea:
                        selected_ins_sequence = [smda_instruction]
                        break
                if selected_ins_sequence:
                    break
        functions_ins_sequence = (
            list(current_function.getInstructions()) if current_function else None
        )
        blocks_ins_sequence = list(current_block.getInstructions()) if current_block else None

        data_bytes = b""
        if not selected_ins_sequence and has_selection:
            data_bytes = self.cc.backend.read_bytes(
                selection_start, selection_end - selection_start
            )
        # Create and show the dialog
        dialog = self.YaraStringBuilderDialog(
            self,
            data=data_bytes,
            selection_sequence=selected_ins_sequence if selected_ins_sequence else None,
            block_sequence=blocks_ins_sequence,
            function_sequence=functions_ins_sequence,
            sha256=self.parent.local_smda_report.sha256 if self.parent.local_smda_report else "",
            offset=current_ea,
            selection_start=selection_start or current_ea,
            selection_end=selection_end or current_ea,
        )
        dialog.exec_()

    def _printFunctionSetDifference(self, smda_report):
        backend_name = self.cc.backend.name
        backend_offsets = set(self.cc.backend.get_function_offsets())
        smda_offsets = {function.offset for function in smda_report.getFunctions()}
        if backend_offsets == smda_offsets:
            print(
                f"[|] SMDA converted report function set matches {backend_name} converted report "
                "function set."
            )
            return
        print(
            f"[!] SMDA disassembly report function set ({len(smda_offsets)}) differs from "
            f"{backend_name} converted report function set ({len(backend_offsets)})!"
        )
        for label, missing in (
            (f"in {backend_name} but not in SMDA report", backend_offsets - smda_offsets),
            (f"in SMDA but not in {backend_name} report", smda_offsets - backend_offsets),
        ):
            if missing:
                offsets = ", ".join(f"0x{offset:x}" for offset in sorted(missing))
                print(f"    Functions {label} ({len(missing)}): {offsets}")
        print("    Using SMDA converted report.")

    def _buildLocalSmdaReport(self, on_ready):
        """Export the report off the UI thread where supported, then call on_ready(report) on the UI
        thread."""
        if self._building:
            self.parent.local_widget.updateActivityInfo(
                "An SMDA report is still being built; try again when it is done."
            )
            return
        self._building = True

        def build():
            try:
                return self.getLocalSmdaReport()
            except Exception:
                self._building = False
                raise

        def done(report):
            self._building = False
            on_ready(report)

        self.cc.backend.run_background("MCRIT: exporting SMDA report", build, done)

    def _onConvertSmdaButtonClicked(self):
        self._buildLocalSmdaReport(self._lookUpConvertedSample)

    def _lookUpConvertedSample(self, local_smda_report):
        if local_smda_report is None:
            self._applyConvertedReport(None)
            return
        # IDA reads the database for the export behind a wait box on its main thread, so the
        # request must not be part of the export
        self._building = True
        server = self.parent.mcrit_interface.server

        def done(_result):
            self._building = False
            if not same_server(server, self.parent.mcrit_interface.server):
                # the server changed while the lookup ran, which dropped its answer: ask the new one
                self._lookUpConvertedSample(local_smda_report)
                return
            self._applyConvertedReport(local_smda_report)

        self.cc.backend.run_request(
            "MCRIT: looking up the converted sample",
            lambda: self.parent.mcrit_interface.querySampleSha256(local_smda_report.sha256),
            done,
        )

    def _applyConvertedReport(self, local_smda_report):
        first_conversion = self.parent.local_smda_report is None
        if first_conversion:
            self.parent.local_smda_report = local_smda_report
        else:
            # a later Convert brings the report up to date with the database
            self._keepMetadata(local_smda_report)
        if (
            first_conversion
            and self.parent.local_smda_report is not None
            and self.parent.remote_sample_entry is not None
        ):
            # the lists are needed once matches show up, so convert does not wait for them; for
            # an unknown sample the family chooser below downloads them instead
            self.cc.backend.run_request(
                "MCRIT: downloading family and sample lists",
                self.parent.getRemoteSampleInformation,
                lambda _result: self.parent.local_widget.updateActivityInfo(
                    "Downloaded all family/sample information from MCRIT"
                ),
            )
        if self.parent.local_smda_report is not None:
            self.exportSmdaAction.setEnabled(True)
            self.uploadSmdaAction.setEnabled(True)
            self.buildYaraStringAction.setEnabled(True)
            # if the conversion found the sample on the server, enable matching and use its meta data
            if self.parent.remote_sample_entry is not None:
                self.getMatchResultAction.setEnabled(True)
                self.parent.local_smda_report.family = self.parent.remote_sample_entry.family
                self.parent.local_smda_report.version = self.parent.remote_sample_entry.version
                self.parent.local_smda_report.is_library = (
                    self.parent.remote_sample_entry.is_library
                )
            # else query for family, version, library instead
            else:
                # the dialog offers the families, so they have to be here first; until it closes,
                # another Convert would open a second one
                self._building = True
                self.cc.backend.run_request(
                    "MCRIT: downloading family and sample lists",
                    self._downloadListsForChooser,
                    lambda _result: self._askSmdaInfo(),
                )
                return
            self._enableMatchWidgets()
        self.parent.local_widget.update()

    def _downloadListsForChooser(self):
        try:
            return self.parent.getRemoteSampleInformation()
        except Exception:
            # a raising request never reaches _askSmdaInfo; the next Convert may try again
            self._building = False
            raise

    def _askSmdaInfo(self):
        dialog = self.SmdaInfoDialog(self)
        dialog.exec_()
        self._building = False
        smda_info = dialog.getSmdaInfo()
        self.parent.local_smda_report.family = smda_info["family"]
        self.parent.local_smda_report.version = smda_info["version"]
        self.parent.local_smda_report.is_library = smda_info["is_library"]
        self._enableMatchWidgets()
        self.parent.local_widget.update()

    def _enableMatchWidgets(self):
        self.parent.block_match_widget.enable()
        self.parent.function_match_widget.enable()

    def _onExportSmdaButtonClicked(self):
        self._buildLocalSmdaReport(self._exportReport)

    def _keepMetadata(self, updated_report):
        """Swap in a re-exported report, keeping the family, version and library flag; after a
        failed re-export (None) the session keeps the report it has."""
        if updated_report is None:
            return None
        current = self.parent.local_smda_report
        if current is not None:
            updated_report.family = current.family
            updated_report.version = current.version
            updated_report.is_library = current.is_library
        self.parent.local_smda_report = updated_report
        return updated_report

    def _exportReport(self, updated_report):
        if self._keepMetadata(updated_report):
            filepath = self.cc.backend.ask_save_file(
                self.parent.local_smda_report.filename + ".smda", "Export SMDA report to file..."
            )
            if filepath:
                try:
                    with open(filepath, "w") as fout:
                        json.dump(
                            self.parent.local_smda_report.toDict(), fout, indent=1, sort_keys=True
                        )
                except OSError as exc:
                    self.parent.local_widget.updateActivityInfo("Export failed: %s." % exc)
                    return
                self.parent.local_widget.updateActivityInfo(
                    'SMDA report exported to: "%s".' % filepath
                )
            else:
                self.parent.local_widget.updateActivityInfo("Export aborted.")
        else:
            self.parent.local_widget.updateActivityInfo(
                "Exporting the SMDA report failed, nothing to export."
            )

    def _onUploadSmdaButtonClicked(self):
        self._buildLocalSmdaReport(self._uploadReport)

    def _uploadReport(self, updated_report):
        if self._keepMetadata(updated_report):
            report = self.parent.local_smda_report
            # a second click while the request runs would upload again
            self.uploadSmdaAction.setEnabled(False)
            self.cc.backend.run_request(
                "MCRIT: uploading the SMDA report",
                lambda: self.parent.mcrit_interface.uploadReport(report),
                self._afterUpload,
            )
        else:
            self.parent.local_widget.updateActivityInfo(
                "Exporting the SMDA report failed, nothing to upload."
            )

    def _afterUpload(self, _result):
        self.uploadSmdaAction.setEnabled(True)
        # check if remote sample exists
        if self.parent.remote_sample_id is not None:
            self.getMatchResultAction.setEnabled(True)
        self.parent.local_widget.update()

    def _onGetMatchResultButtonClicked(self):
        sample_id = self.parent.remote_sample_id
        if sample_id is None:
            self.parent.local_widget.updateActivityInfo(
                "No remote Sample present yet, can't request a matching or query results."
            )
            return
        # enabled again once the chosen result is shown, so no second dialog opens meanwhile
        self.getMatchResultAction.setEnabled(False)
        self.cc.backend.run_request(
            "MCRIT: fetching matching jobs",
            lambda: self.parent.mcrit_interface.queryJobs(sample_id=sample_id),
            lambda jobs: self._chooseMatchingJob(sample_id, jobs),
        )

    def _chooseMatchingJob(self, sample_id, jobs):
        if jobs is None:
            self.getMatchResultAction.setEnabled(True)
            return
        # check which job the user wants to use as reference
        dialog = self.ResultChooserDialog(self, job_infos=jobs)
        dialog.exec_()
        dialog_result = dialog.getResultChosen()
        selected_job_id = dialog_result["selected_job_id"]
        # if user wants to request a new matching, schedule it via client
        if dialog_result["is_requesting_matching_job"]:
            self.cc.backend.run_request(
                "MCRIT: requesting a matching job",
                lambda: self.parent.mcrit_interface.requestMatchingJob(
                    sample_id, force_update=True
                ),
                lambda _job_id: self._showMatchingResult(False),
            )
        # if otherwise a job was finished and a job_id selected, fetch the data
        elif selected_job_id:
            # we already have this matching data, so we can skip and save time
            if self.parent.matching_job_id is not None and (
                self.parent.matching_job_id == selected_job_id
            ):
                self._showMatchingResult(True)
            else:
                self.cc.backend.run_request(
                    "MCRIT: downloading the matching result",
                    lambda: self.parent.mcrit_interface.getMatchingJobById(selected_job_id),
                    lambda _result: self._showMatchingResult(True),
                )
        else:
            self._showMatchingResult(False)

    def _showMatchingResult(self, focus_overview):
        self.getMatchResultAction.setEnabled(True)
        if focus_overview:
            self.setTabFocus(self.parent.function_widget.name)
            self.hideLocalWidget()
        self.parent.function_widget.update()
        self.parent.sample_widget.update()
        if self.parent.config.OVERVIEW_FETCH_LABELS_AUTOMATICALLY:
            self.parent.function_widget.fetchLabels()

    def hideLocalWidget(self):
        self.splitter.setSizes([0, 1])

    def setTabFocus(self, widget_name):
        """
        Can be used by MCRIT4IDA widgets to set focus to a widget, identified by name.
        @param widget_name: A widget name
        @type widget_name: str
        """
        for widget in self.tabbed_widgets:
            if widget.name == widget_name:
                tab_index = self.tabs.indexOf(widget)
                self.tabs.setCurrentIndex(tab_index)
        return
