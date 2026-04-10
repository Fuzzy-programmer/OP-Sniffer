#include "mainwindow.h"
#include "./ui_mainwindow.h"

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    setWindowTitle("OP-Sniffer 🔥");

    model = new QStandardItemModel(this);

    model->setHorizontalHeaderLabels({
        "Time", "Src IP", "Dst IP",
        "Protocol", "Src Port", "Dst Port", "Length", "Info"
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
    header->setSectionResizeMode(7, QHeaderView::Stretch); // ✅ Info column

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
    //ui->protocolBox->addItem("DNS");
    //ui->protocolBox->addItem("HTTP");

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
    if (time.length() > 11)
        time = time.mid(11, 12);

    // 🔥 Create items
    QStandardItem *timeItem = new QStandardItem(time);
    QStandardItem *srcItem = new QStandardItem(obj["src_ip"].toString());
    QStandardItem *dstItem = new QStandardItem(obj["dst_ip"].toString());
    QStandardItem *protoItem = new QStandardItem(obj["protocol"].toString());
    QStandardItem *srcPortItem = new QStandardItem(QString::number(obj["src_port"].toInt()));
    QStandardItem *dstPortItem = new QStandardItem(QString::number(obj["dst_port"].toInt()));
    QStandardItem *lenItem = new QStandardItem(QString::number(obj["length"].toInt()));
    QStandardItem *infoItem = new QStandardItem(obj["info"].toString());

    // 🔥 Insert items
    model->setItem(0, 0, timeItem);
    model->setItem(0, 1, srcItem);
    model->setItem(0, 2, dstItem);
    model->setItem(0, 3, protoItem);
    model->setItem(0, 4, srcPortItem);
    model->setItem(0, 5, dstPortItem);
    model->setItem(0, 6, lenItem);
    model->setItem(0, 7, infoItem);

    // 🔥 Store JSON (for details panel)
    timeItem->setData(message);

    // 🔥 Row coloring (FIXED + improved)
    QString protocol = obj["protocol"].toString();
    QColor color;

    if (protocol == "HTTP") {
        color = QColor(20, 80, 20);     // deep green
    } else if (protocol == "DNS") {
        color = QColor(20, 20, 100);    // deep blue
    } else if (protocol == "TCP") {
        color = QColor(100, 80, 20);    // warm amber
    } else if (protocol == "UDP") {
        color = QColor(50, 50, 50);     // neutral gray
    } else {
        color = QColor(25, 25, 25);     // background
    }

    for (int col = 0; col < 8; col++) { // ✅ FIX (was 7)
        auto item = model->item(0, col);
        if (item) item->setBackground(color);
    }

    // 🔥 Limit rows (smooth UI)
    if (model->rowCount() > 1000) {
        model->removeRow(model->rowCount() - 1);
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

    // 🔥 Pretty print JSON
    QString pretty = doc.toJson(QJsonDocument::Indented);

    ui->detailsBox->setText(pretty);
}

MainWindow::~MainWindow()
{
    delete ui;
}
