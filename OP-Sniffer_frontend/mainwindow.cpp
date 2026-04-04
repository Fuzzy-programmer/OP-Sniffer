#include "mainwindow.h"
#include "./ui_mainwindow.h"

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    setWindowTitle("Packet Sniffer UI 🔥");

    model = new QStandardItemModel(this);

    model->setHorizontalHeaderLabels({
        "Time", "Src IP", "Dst IP",
        "Protocol", "Src Port", "Dst Port", "Length"
    });

    ui->tableView->setModel(model);

    // 🔥 Column resize
    auto header = ui->tableView->horizontalHeader();

    header->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    header->setSectionResizeMode(1, QHeaderView::Stretch);
    header->setSectionResizeMode(2, QHeaderView::Stretch);
    header->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    header->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    header->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    header->setSectionResizeMode(6, QHeaderView::ResizeToContents);

    // 🔥 Row selection
    ui->tableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    ui->tableView->setSelectionMode(QAbstractItemView::SingleSelection);

    // 🔥 WebSocket
    socket.open(QUrl("ws://localhost:8080/ws"));

    connect(&socket, &QWebSocket::textMessageReceived,
            this, &MainWindow::onMessageReceived);

    // 🔥 Filter dropdown
    ui->protocolBox->addItem("All");
    ui->protocolBox->addItem("TCP");
    ui->protocolBox->addItem("UDP");

    connect(ui->applyButton, &QPushButton::clicked,
            this, &MainWindow::applyFilter);

    // 🔥 Clear button
    connect(ui->clear, &QPushButton::clicked, this, [=]() {
        ui->protocolBox->setCurrentIndex(0);
        ui->portInput->clear();

        QJsonObject filter;
        filter["protocol"] = "";
        filter["port"] = 0;

        QJsonDocument doc(filter);
        socket.sendTextMessage(doc.toJson());
    });

    // 🔥 Row click → details panel
    connect(ui->tableView, &QTableView::clicked,
            this, &MainWindow::onRowClicked);
}

void MainWindow::onMessageReceived(QString message)
{
    QJsonDocument doc = QJsonDocument::fromJson(message.toUtf8());
    QJsonObject obj = doc.object();

    model->insertRow(0);

    // 🔥 Format time
    QString time = obj["timestamp"].toString();
    time = time.mid(11, 12);

    model->setItem(0, 0, new QStandardItem(time));
    model->setItem(0, 1, new QStandardItem(obj["src_ip"].toString()));
    model->setItem(0, 2, new QStandardItem(obj["dst_ip"].toString()));
    model->setItem(0, 3, new QStandardItem(obj["protocol"].toString()));
    model->setItem(0, 4, new QStandardItem(QString::number(obj["src_port"].toInt())));
    model->setItem(0, 5, new QStandardItem(QString::number(obj["dst_port"].toInt())));
    model->setItem(0, 6, new QStandardItem(QString::number(obj["length"].toInt())));

    // 🔥 Store full JSON for details panel
    model->item(0, 0)->setData(message);

    // 🔥 Row coloring
    QString protocol = obj["protocol"].toString();
    QColor color;

    if (protocol == "TCP") color = QColor(30, 30, 80);
    else if (protocol == "UDP") color = QColor(30, 80, 30);

    for (int col = 0; col < 7; col++) {
        auto item = model->item(0, col);
        if (item) item->setBackground(color);
    }

    // 🔥 Limit rows
    if (model->rowCount() > 1000) {
        model->removeRow(1000);
    }
}

void MainWindow::applyFilter()
{
    QString protocol = ui->protocolBox->currentText();

    if (protocol == "All") {
        protocol = "";
    } else {
        protocol = protocol.toLower();
    }

    int port = ui->portInput->text().toInt();

    QJsonObject filter;
    filter["protocol"] = protocol;
    filter["port"] = port;

    QJsonDocument doc(filter);

    socket.sendTextMessage(doc.toJson());
}

void MainWindow::onRowClicked(const QModelIndex &index)
{
    int row = index.row();

    QString json = model->item(row, 0)->data().toString();

    QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8());

    // Pretty print JSON
    QString pretty = doc.toJson(QJsonDocument::Indented);

    ui->detailsBox->setText(pretty);
}

MainWindow::~MainWindow()
{
    delete ui;
}
