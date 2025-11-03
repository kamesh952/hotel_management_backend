require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(bodyParser.json());

// MongoDB connection
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
  dbName: 'Hotel_DB'
})
.then(() => console.log('MongoDB connected'))
.catch(err => {
  console.error('MongoDB connection error:', err);
  process.exit(1);
});

// Updated User Schema with email and personal details
const userSchema = new mongoose.Schema({
  firstName: { type: String, required: true },
  lastName: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['admin', 'staff'], default: 'staff' },
  lastLogin: { type: Date },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

// Add pre-save hook to update timestamps
userSchema.pre('save', function(next) {
  this.updatedAt = Date.now();
  next();
});

const guestSchema = new mongoose.Schema({
  firstName: { type: String, required: true },
  lastName: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  phone: { type: String, required: true },
  address: {
    street: { type: String },
    city: { type: String },
    state: { type: String },
    zipCode: { type: String },
    country: { type: String }
  },
  idType: { type: String, enum: ['passport', 'driving_license', 'national_id'], required: true },
  idNumber: { type: String, required: true },
  dateOfBirth: { type: Date },
  nationality: { type: String },
  preferences: {
    roomType: { type: String },
    smokingPreference: { type: String, enum: ['smoking', 'non-smoking'], default: 'non-smoking' },
    bedPreference: { type: String, enum: ['single', 'double', 'king', 'queen'] },
    floorPreference: { type: String, enum: ['low', 'high', 'no-preference'], default: 'no-preference' },
    specialRequests: [{ type: String }]
  },
  loyaltyProgram: {
    memberId: { type: String },
    tier: { type: String, enum: ['bronze', 'silver', 'gold', 'platinum'], default: 'bronze' },
    points: { type: Number, default: 0 }
  },
  emergencyContact: {
    name: { type: String },
    relationship: { type: String },
    phone: { type: String }
  },
  isVIP: { type: Boolean, default: false },
  blacklisted: { type: Boolean, default: false },
  notes: [{ 
    note: { type: String },
    addedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    addedAt: { type: Date, default: Date.now }
  }],
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

const roomSchema = new mongoose.Schema({
  room_number: { type: String, required: true, unique: true },
  type: { type: String, required: true },
  price: { type: Number, required: true },
  status: { 
    type: String, 
    enum: ['available', 'occupied', 'maintenance'], 
    default: 'available' 
  },
  amenities: [{ type: String }],
  capacity: { type: Number, required: true },
  floor: { type: Number, required: true }
});

const bookingSchema = new mongoose.Schema({
  room: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'Room', 
    required: true 
  },
  guest: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'Guest', 
    required: true 
  },
  checkIn: { type: Date, required: true },
  checkOut: { type: Date, required: true },
  actualCheckIn: { type: Date },
  actualCheckOut: { type: Date },
  adults: { type: Number, required: true, default: 1 },
  children: { type: Number, default: 0 },
  status: { 
    type: String, 
    enum: ['booked', 'checked-in', 'checked-out', 'cancelled', 'no-show'], 
    default: 'booked' 
  },
  totalPrice: { type: Number, required: true },
  paidAmount: { type: Number, default: 0 },
  paymentStatus: { type: String, enum: ['pending', 'partial', 'paid', 'refunded'], default: 'pending' },
  bookingSource: { type: String, enum: ['walk-in', 'online', 'phone', 'email'], default: 'walk-in' },
  specialRequests: [{ type: String }],
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

// Update timestamps middleware
guestSchema.pre('save', function(next) {
  this.updatedAt = Date.now();
  next();
});

bookingSchema.pre('save', function(next) {
  this.updatedAt = Date.now();
  next();
});

// Create models after all schemas are defined
const User = mongoose.model('User', userSchema);
const Guest = mongoose.model('Guest', guestSchema);
const Room = mongoose.model('Room', roomSchema);
const Booking = mongoose.model('Booking', bookingSchema);

// JWT middleware
const authenticateJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (authHeader) {
    const token = authHeader.split(' ')[1];
    
    jwt.verify(token, process.env.JWT_SECRET || 'your_jwt_secret', (err, user) => {
      if (err) return res.sendStatus(403);
      req.user = user;
      next();
    });
  } else {
    res.sendStatus(401);
  }
};

// Check room availability
const isRoomAvailable = async (roomId, checkIn, checkOut, excludeBookingId = null) => {
  const conditions = {
    room: roomId,
    status: { $in: ['booked', 'checked-in'] },
    $or: [{ checkIn: { $lt: checkOut }, checkOut: { $gt: checkIn } }]
  };

  if (excludeBookingId) conditions._id = { $ne: excludeBookingId };
  
  const existingBooking = await Booking.findOne(conditions);
  return !existingBooking;
};

// Updated Auth Routes with email login and enhanced registration

// Registration with JWT
app.post('/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password, role } = req.body;
    
    // Validate required fields
    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({ error: 'All fields (firstName, lastName, email, password) are required' });
    }
    
    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }
    
    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'User with this email already exists' });
    }
    
    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);
    
    // Create new user
    const newUser = new User({ 
      firstName, 
      lastName, 
      email, 
      password: hashedPassword, 
      role: role || 'staff' 
    });
    
    await newUser.save();
    
    // Generate JWT token for the new user
    const token = jwt.sign(
      { 
        userId: newUser._id, 
        email: newUser.email, 
        role: newUser.role,
        firstName: newUser.firstName,
        lastName: newUser.lastName
      },
      process.env.JWT_SECRET || 'your_jwt_secret',
      { expiresIn: '1h' }
    );
    
    res.status(201).json({ 
      message: 'User created successfully',
      token,
      user: {
        id: newUser._id,
        firstName: newUser.firstName,
        lastName: newUser.lastName,
        email: newUser.email,
        role: newUser.role
      }
    });
  } catch (error) {
    if (error.code === 11000) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    res.status(500).json({ error: 'Internal server error', details: error.message });
  }
});

// Login with email
app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    // Validate required fields
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }
    
    // Find user by email
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    
    // Check password
    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    
    // Update last login time
    user.lastLogin = new Date();
    await user.save();
    
    // Generate JWT token
    const token = jwt.sign(
      { 
        userId: user._id, 
        email: user.email, 
        role: user.role,
        firstName: user.firstName,
        lastName: user.lastName
      },
      process.env.JWT_SECRET || 'your_jwt_secret',
      { expiresIn: '1h' }
    );
    
    res.json({ 
      token,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error', details: error.message });
  }
});

// Get current user profile
app.get('/profile', authenticateJWT, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select('-password');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update user profile
app.put('/profile', authenticateJWT, async (req, res) => {
  try {
    const { firstName, lastName } = req.body;
    const updates = {};
    
    if (firstName) updates.firstName = firstName;
    if (lastName) updates.lastName = lastName;
    
    const user = await User.findByIdAndUpdate(
      req.user.userId,
      updates,
      { new: true, runValidators: true }
    ).select('-password');
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Change password
app.put('/change-password', authenticateJWT, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required' });
    }
    
    const user = await User.findById(req.user.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    // Verify current password
    const match = await bcrypt.compare(currentPassword, user.password);
    if (!match) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }
    
    // Hash new password
    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();
    
    res.json({ message: 'Password updated successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Guest Routes (remaining routes stay the same)
app.post('/guests', authenticateJWT, async (req, res) => {
  try {
    const newGuest = new Guest(req.body);
    await newGuest.save();
    res.status(201).json(newGuest);
  } catch (error) {
    if (error.code === 11000) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    res.status(500).json({ error: 'Internal server error', details: error.message });
  }
});

app.get('/guests', authenticateJWT, async (req, res) => {
  try {
    const { search, page = 1, limit = 10 } = req.query;
    let query = {};
    
    if (search) {
      query = {
        $or: [
          { firstName: { $regex: search, $options: 'i' } },
          { lastName: { $regex: search, $options: 'i' } },
          { email: { $regex: search, $options: 'i' } },
          { phone: { $regex: search, $options: 'i' } }
        ]
      };
    }
    
    const guests = await Guest.find(query)
      .sort({ createdAt: -1 })
      .limit(limit * 1)
      .skip((page - 1) * limit);
    
    const total = await Guest.countDocuments(query);
    
    res.json({
      guests,
      totalPages: Math.ceil(total / limit),
      currentPage: page,
      total
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/guests/:id', authenticateJWT, async (req, res) => {
  try {
    const guest = await Guest.findById(req.params.id).populate('notes.addedBy', 'username');
    if (!guest) return res.status(404).json({ error: 'Guest not found' });
    res.json(guest);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/guests/:id', authenticateJWT, async (req, res) => {
  try {
    const guest = await Guest.findByIdAndUpdate(
      req.params.id, 
      req.body, 
      { new: true, runValidators: true }
    );
    if (!guest) return res.status(404).json({ error: 'Guest not found' });
    res.json(guest);
  } catch (error) {
    if (error.code === 11000) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.delete('/guests/:id', authenticateJWT, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  try {
    // Check if guest has any bookings
    const hasBookings = await Booking.exists({ guest: req.params.id });
    if (hasBookings) {
      return res.status(400).json({ error: 'Cannot delete guest with existing bookings' });
    }
    
    const guest = await Guest.findByIdAndDelete(req.params.id);
    if (!guest) return res.status(404).json({ error: 'Guest not found' });
    res.json({ message: 'Guest deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Add note to guest
app.post('/guests/:id/notes', authenticateJWT, async (req, res) => {
  try {
    const { note } = req.body;
    const guest = await Guest.findById(req.params.id);
    if (!guest) return res.status(404).json({ error: 'Guest not found' });
    
    guest.notes.push({
      note,
      addedBy: req.user.userId
    });
    
    await guest.save();
    await guest.populate('notes.addedBy', 'username');
    res.json(guest);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get guest booking history
app.get('/guests/:id/bookings', authenticateJWT, async (req, res) => {
  try {
    const bookings = await Booking.find({ guest: req.params.id })
      .populate('room', 'room_number type')
      .sort({ createdAt: -1 });
    res.json(bookings);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Room routes (remaining routes stay the same)
app.post('/rooms', authenticateJWT, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  try {
    const newRoom = new Room(req.body);
    await newRoom.save();
    res.status(201).json(newRoom);
  } catch (error) {
    if (error.code === 11000) return res.status(400).json({ error: 'Room number must be unique' });
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/rooms', authenticateJWT, async (req, res) => {
  try {
    const { status, type } = req.query;
    let query = {};
    
    if (status) query.status = status;
    if (type) query.type = type;
    
    const rooms = await Room.find(query).sort({ room_number: 1 });
    res.json(rooms);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/rooms/:id', authenticateJWT, async (req, res) => {
  try {
    const room = await Room.findById(req.params.id);
    if (!room) return res.status(404).json({ error: 'Room not found' });
    res.json(room);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/rooms/:id', authenticateJWT, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  try {
    const room = await Room.findByIdAndUpdate(
      req.params.id, 
      req.body, 
      { new: true, runValidators: true }
    );
    if (!room) return res.status(404).json({ error: 'Room not found' });
    res.json(room);
  } catch (error) {
    if (error.code === 11000) return res.status(400).json({ error: 'Room number must be unique' });
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.delete('/rooms/:id', authenticateJWT, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  try {
    // Check if room has any bookings
    const hasBookings = await Booking.exists({ room: req.params.id });
    if (hasBookings) {
      return res.status(400).json({ error: 'Cannot delete room with existing bookings' });
    }
    
    const room = await Room.findByIdAndDelete(req.params.id);
    if (!room) return res.status(404).json({ error: 'Room not found' });
    res.json({ message: 'Room deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Booking routes (remaining routes stay the same)
app.post('/bookings', authenticateJWT, async (req, res) => {
  try {
    const { room, guest, checkIn, checkOut, adults, children, specialRequests } = req.body;
    
    if (new Date(checkIn) >= new Date(checkOut)) {
      return res.status(400).json({ error: 'Check-out date must be after check-in date' });
    }
    
    const roomData = await Room.findById(room);
    if (!roomData) return res.status(404).json({ error: 'Room not found' });
    
    const guestData = await Guest.findById(guest);
    if (!guestData) return res.status(404).json({ error: 'Guest not found' });
    
    const available = await isRoomAvailable(room, checkIn, checkOut);
    if (!available) return res.status(400).json({ error: 'Room not available for selected dates' });
    
    const nights = Math.ceil((new Date(checkOut) - new Date(checkIn)) / (1000 * 60 * 60 * 24));
    const totalPrice = nights * roomData.price;
    
    const newBooking = new Booking({ 
      room, 
      guest, 
      checkIn, 
      checkOut, 
      adults: adults || 1, 
      children: children || 0,
      totalPrice,
      specialRequests: specialRequests || [],
      createdBy: req.user.userId
    });
    
    await newBooking.save();
    await newBooking.populate(['room', 'guest', 'createdBy']);
    res.status(201).json(newBooking);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error', details: error.message });
  }
});

app.get('/bookings', authenticateJWT, async (req, res) => {
  try {
    const { status, page = 1, limit = 10 } = req.query;
    let query = {};
    
    if (status) query.status = status;
    
    const bookings = await Booking.find(query)
      .populate('room', 'room_number type')
      .populate('guest', 'firstName lastName email phone')
      .populate('createdBy', 'username')
      .sort({ createdAt: -1 })
      .limit(limit * 1)
      .skip((page - 1) * limit);
    
    const total = await Booking.countDocuments(query);
    
    res.json({
      bookings,
      totalPages: Math.ceil(total / limit),
      currentPage: page,
      total
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/bookings/:id', authenticateJWT, async (req, res) => {
  try {
    const booking = await Booking.findById(req.params.id)
      .populate('room')
      .populate('guest')
      .populate('createdBy', 'username');
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    res.json(booking);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.put('/bookings/:id', authenticateJWT, async (req, res) => {
  try {
    const { room, checkIn, checkOut } = req.body;
    const bookingId = req.params.id;
    
    // Get the existing booking
    const existingBooking = await Booking.findById(bookingId);
    if (!existingBooking) return res.status(404).json({ error: 'Booking not found' });
    
    // If room or dates are being changed, check availability
    if (room || checkIn || checkOut) {
      const roomId = room || existingBooking.room;
      const checkInDate = checkIn ? new Date(checkIn) : existingBooking.checkIn;
      const checkOutDate = checkOut ? new Date(checkOut) : existingBooking.checkOut;
      
      if (checkInDate >= checkOutDate) {
        return res.status(400).json({ error: 'Check-out date must be after check-in date' });
      }
      
      const available = await isRoomAvailable(roomId, checkInDate, checkOutDate, bookingId);
      if (!available) return res.status(400).json({ error: 'Room not available for selected dates' });
      
      // Recalculate total price if dates or room changed
      if (room || checkIn || checkOut) {
        const roomData = await Room.findById(roomId);
        const nights = Math.ceil((checkOutDate - checkInDate) / (1000 * 60 * 60 * 24));
        req.body.totalPrice = nights * roomData.price;
      }
    }
    
    const updatedBooking = await Booking.findByIdAndUpdate(
      bookingId,
      req.body,
      { new: true, runValidators: true }
    )
    .populate('room')
    .populate('guest');
    
    res.json(updatedBooking);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error', details: error.message });
  }
});

app.delete('/bookings/:id', authenticateJWT, async (req, res) => {
  try {
    const booking = await Booking.findById(req.params.id);
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    
    // Only allow deletion if booking is not checked in
    if (booking.status === 'checked-in') {
      return res.status(400).json({ error: 'Cannot delete a checked-in booking' });
    }
    
    await Booking.findByIdAndDelete(req.params.id);
    res.json({ message: 'Booking deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Check-in guest
app.post('/bookings/:id/checkin', authenticateJWT, async (req, res) => {
  try {
    const booking = await Booking.findById(req.params.id);
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    
    if (booking.status !== 'booked') {
      return res.status(400).json({ error: 'Booking is not in booked status' });
    }
    
    booking.status = 'checked-in';
    booking.actualCheckIn = new Date();
    await booking.save();
    
    // Update room status
    await Room.findByIdAndUpdate(booking.room, { status: 'occupied' });
    
    await booking.populate(['room', 'guest']);
    res.json(booking);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Check-out guest
app.post('/bookings/:id/checkout', authenticateJWT, async (req, res) => {
  try {
    const booking = await Booking.findById(req.params.id);
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    
    if (booking.status !== 'checked-in') {
      return res.status(400).json({ error: 'Guest is not checked in' });
    }
    
    booking.status = 'checked-out';
    booking.actualCheckOut = new Date();
    await booking.save();
    
    // Update room status
    await Room.findByIdAndUpdate(booking.room, { status: 'available' });
    
    await booking.populate(['room', 'guest']);
    res.json(booking);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Cancel booking
app.post('/bookings/:id/cancel', authenticateJWT, async (req, res) => {
  try {
    const booking = await Booking.findById(req.params.id);
    if (!booking) return res.status(404).json({ error: 'Booking not found' });
    
    if (booking.status !== 'booked') {
      return res.status(400).json({ error: 'Only booked reservations can be cancelled' });
    }
    
    booking.status = 'cancelled';
    await booking.save();
    
    res.json(booking);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Available rooms
app.get('/rooms/available', authenticateJWT, async (req, res) => {
  try {
    const { checkIn, checkOut, type } = req.query;
    if (!checkIn || !checkOut) return res.status(400).json({ error: 'Check-in and check-out dates are required' });
    
    const overlappingBookings = await Booking.find({
      status: { $in: ['booked', 'checked-in'] },
      $or: [{ checkIn: { $lt: new Date(checkOut) }, checkOut: { $gt: new Date(checkIn) } }]
    }).distinct('room');
    
    const query = {
      _id: { $nin: overlappingBookings },
      status: 'available'
    };
    
    if (type) query.type = type;
    
    const availableRooms = await Room.find(query);
    
    res.json(availableRooms);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Dashboard stats
app.get('/dashboard/stats', authenticateJWT, async (req, res) => {
  try {
    const totalGuests = await Guest.countDocuments();
    const totalRooms = await Room.countDocuments();
    const occupiedRooms = await Room.countDocuments({ status: 'occupied' });
    const currentBookings = await Booking.countDocuments({ status: 'checked-in' });
    const todayCheckIns = await Booking.countDocuments({
      status: 'booked',
      checkIn: {
        $gte: new Date(new Date().setHours(0, 0, 0, 0)),
        $lt: new Date(new Date().setHours(23, 59, 59, 999))
      }
    });
    const todayCheckOuts = await Booking.countDocuments({
      status: 'checked-in',
      checkOut: {
        $gte: new Date(new Date().setHours(0, 0, 0, 0)),
        $lt: new Date(new Date().setHours(23, 59, 59, 999))
      }
    });
    
    res.json({
      totalGuests,
      totalRooms,
      occupiedRooms,
      availableRooms: totalRooms - occupiedRooms,
      occupancyRate: ((occupiedRooms / totalRooms) * 100).toFixed(1),
      currentBookings,
      todayCheckIns,
      todayCheckOuts
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.listen(port, () => console.log(`Server running on port ${port}`));