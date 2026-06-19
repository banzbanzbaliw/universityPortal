import express from 'express';
import path from 'path';
import cors from 'cors';
import crypto from 'crypto';
import { createServer as createViteServer } from 'vite';
import { dbInstance, User, Section, Subject, Class, ClassSchedule, EnrolledStudent, Attendance } from './src/db.js';

const app = express();
const PORT = 3000;

// Enable JSON parser and CORS
app.use(express.json());
app.use(cors());

// Secret key for signing custom tokens
const TOKEN_SECRET = process.env.JWT_SECRET || 'attendance_monitoring_system_super_secret_key_2026';

// Elegant Token Utility mimicking JWT inside a robust single helper
function generateToken(payload: { user_id: string; role: 'Teacher' | 'Student' }): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 24 * 60 * 60 * 1000 })).toString('base64url');
  const signature = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${signature}`;
}

function verifyToken(token: string): { user_id: string; role: 'Teacher' | 'Student' } | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, signature] = parts;
    const expectedSig = crypto
      .createHmac('sha256', TOKEN_SECRET)
      .update(`${header}.${body}`)
      .digest('base64url');
    if (signature !== expectedSig) return null;
    
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf-8'));
    if (payload.exp && Date.now() > payload.exp) {
      return null; // Expired
    }
    return payload;
  } catch (e) {
    return null;
  }
}

// REST Middleware for Authorization check (optional but provides extra security and realism)
const authMiddleware = (req: express.Request, res: express.Response, next: express.NextFunction) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return next(); // Default to soft mode to avoid breaking client if authorization is omitted
  }
  const token = authHeader.split(' ')[1];
  const decoded = verifyToken(token);
  if (decoded) {
    (req as any).user = decoded;
  }
  next();
};

app.use(authMiddleware);

// --- ALL ENDPOINTS SUPPORT BOTH "/api/endpoint" AND "/endpoint" ---

// Auxiliary lists for UX
// GET all students
const handleStudentsGet = (req: express.Request, res: express.Response) => {
  const db = dbInstance.getData();
  // Filter users with role "Student"
  const students = db.users.filter(u => u.role === 'Student').map(u => {
    const { password, ...safeUser } = u;
    return safeUser;
  });
  res.json(students);
};
app.get('/api/students', handleStudentsGet);
app.get('/students', handleStudentsGet);

// POST Create Student / Teacher (User Management)
const handleUsersPost = (req: express.Request, res: express.Response) => {
  const { username, password, firstname, lastname, email, role, user_id } = req.body;
  
  if (!username || !password || !firstname || !lastname || !email || !role || !user_id) {
    return res.status(400).json({ error: "Missing required user fields" });
  }

  const db = dbInstance.getData();
  
  if (db.users.some(u => u.username === username || u.user_id === user_id)) {
    return res.status(400).json({ error: "Username or User ID already exists" });
  }

  const newUser: User = {
    id: 'u-' + Math.random().toString(36).substring(2, 9),
    user_id,
    username,
    password,
    firstname,
    lastname,
    email,
    role: role === 'Teacher' ? 'Teacher' : 'Student',
    created_date: new Date().toISOString(),
    archive_date: null
  };

  db.users.push(newUser);
  dbInstance.writeData(db);

  const { password: _, ...safeUser } = newUser;
  res.status(201).json({ message: "User registered successfully", user: safeUser });
};
app.post('/api/users', handleUsersPost);
app.post('/users', handleUsersPost);

// GET all subjects (auxiliary)
const handleSubjectsGet = (req: express.Request, res: express.Response) => {
  const db = dbInstance.getData();
  res.json(db.subjects);
};
app.get('/api/subjects', handleSubjectsGet);
app.get('/subjects', handleSubjectsGet);

// POST Create subject (auxiliary)
const handleSubjectsPost = (req: express.Request, res: express.Response) => {
  const { subject_code, subject_name, description } = req.body;
  if (!subject_code || !subject_name) {
    return res.status(400).json({ error: "Subject code and name are required" });
  }
  const db = dbInstance.getData();
  const index = 'sub-' + Math.random().toString(36).substring(2, 9);
  const newSubject: Subject = {
    subject_id: index,
    subject_code,
    subject_name,
    description: description || '',
    created_at: new Date().toISOString()
  };
  db.subjects.push(newSubject);
  dbInstance.writeData(db);
  res.status(201).json(newSubject);
};
app.post('/api/subjects', handleSubjectsPost);
app.post('/subjects', handleSubjectsPost);


// 1. Log in user: GET /login and POST /login
const handleLogin = (req: express.Request, res: express.Response) => {
  // Support reading username/password from both GET (query parameters) and POST (req.body)
  const username = (req.body?.username || req.query?.username) as string;
  const password = (req.body?.password || req.query?.password) as string;

  if (!username || !password) {
    return res.status(400).json({ message: "Username and password are required" });
  }

  const db = dbInstance.getData();
  const user = db.users.find(u => u.username.toLowerCase() === username.toLowerCase() && u.password === password);

  if (!user) {
    return res.status(401).json({ message: "Invalid username or password" });
  }

  const token = generateToken({ user_id: user.user_id, role: user.role });

  res.json({
    message: "Login successful",
    role: user.role,
    token,
    user_id: user.user_id,
    firstName: user.firstname,
    lastName: user.lastname,
    email: user.email
  });
};

app.get('/api/login', handleLogin);
app.post('/api/login', handleLogin);
app.get('/login', handleLogin);
app.post('/login', handleLogin);


// 2. Section Management

// GET Section
const handleSectionGet = (req: express.Request, res: express.Response) => {
  const db = dbInstance.getData();
  res.json(db.sections);
};
app.get('/api/section', handleSectionGet);
app.get('/section', handleSectionGet);

// POST Section
const handleSectionPost = (req: express.Request, res: express.Response) => {
  const { section_name, year_level, school_year } = req.body;
  if (!section_name || !year_level || !school_year) {
    return res.status(400).json({ error: "Missing required fields for section" });
  }

  const db = dbInstance.getData();
  const section_id = 'sec-' + Math.random().toString(36).substring(2, 9);
  const newSection: Section = {
    section_id,
    section_name,
    year_level,
    school_year
  };

  db.sections.push(newSection);
  dbInstance.writeData(db);
  res.status(201).json(newSection);
};
app.post('/api/section', handleSectionPost);
app.post('/section', handleSectionPost);


// 3. Class Management

// GET Class
const handleClassGet = (req: express.Request, res: express.Response) => {
  const db = dbInstance.getData();
  // We enrich Classes with subject, section, and teacher details for visual UI richness
  const enrichedClasses = db.classes.map(cls => {
    const section = db.sections.find(s => s.section_id === cls.section_id);
    const subject = db.subjects.find(sub => sub.subject_id === cls.subject_id);
    const teacher = db.users.find(u => u.user_id === cls.teacher_id);
    return {
      ...cls,
      section_name: section?.section_name || 'N/A',
      year_level: section?.year_level || 'N/A',
      subject_code: subject?.subject_code || 'N/A',
      subject_name: subject?.subject_name || 'N/A',
      description: subject?.description || '',
      teacher_name: teacher ? `${teacher.firstname} ${teacher.lastname}` : 'N/A'
    };
  });
  res.json(enrichedClasses);
};
app.get('/api/class', handleClassGet);
app.get('/class', handleClassGet);

// POST Class
const handleClassPost = (req: express.Request, res: express.Response) => {
  const { teacher_id, section_id, subject_id, semester, subject_name } = req.body;
  if (!teacher_id || !section_id || !subject_id || !semester) {
    return res.status(400).json({ error: "Missing required fields for class" });
  }

  const db = dbInstance.getData();
  
  // If a subject name is provided but subject_id doesn't exist, we can handle it
  let finalSubjectId = subject_id;
  if (subject_id === 'new' && subject_name) {
    // Create new subject on the fly
    const sub_id = 'sub-' + Math.random().toString(36).substring(2, 9);
    const newSub: Subject = {
      subject_id: sub_id,
      subject_code: subject_name.replace(/\s+/g, '').slice(0, 7).toUpperCase(),
      subject_name: subject_name,
      description: 'Auto-created subject',
      created_at: new Date().toISOString()
    };
    db.subjects.push(newSub);
    finalSubjectId = sub_id;
  }

  const class_id = 'cls-' + Math.random().toString(36).substring(2, 9);
  const newClass: Class = {
    class_id,
    teacher_id,
    section_id: finalSubjectId === subject_id ? section_id : section_id,
    subject_id: finalSubjectId,
    semester
  };

  db.classes.push(newClass);
  dbInstance.writeData(db);
  res.status(201).json(newClass);
};
app.post('/api/class', handleClassPost);
app.post('/class', handleClassPost);


// 4. Class Schedule Management

// GET Class Schedule
const handleClassScheduleGet = (req: express.Request, res: express.Response) => {
  const db = dbInstance.getData();
  // Enrich schedule with class context (subject code/name, room, etc.)
  const enrichedSchedules = db.class_schedules.map(sch => {
    const cls = db.classes.find(c => c.class_id === sch.class_id);
    const subject = cls ? db.subjects.find(sub => sub.subject_id === cls.subject_id) : null;
    const section = cls ? db.sections.find(s => s.section_id === cls.section_id) : null;
    return {
      ...sch,
      semester: cls?.semester || 'N/A',
      section_name: section?.section_name || 'N/A',
      subject_code: subject?.subject_code || 'N/A',
      subject_name: subject?.subject_name || 'N/A'
    };
  });
  res.json(enrichedSchedules);
};
app.get('/api/classSchedule', handleClassScheduleGet);
app.get('/classSchedule', handleClassScheduleGet);

// POST Class Schedule
const handleClassSchedulePost = (req: express.Request, res: express.Response) => {
  const { class_id, type, day, start_time, end_time, assigned_room } = req.body;
  if (!class_id || !type || !day || !start_time || !end_time || !assigned_room) {
    return res.status(400).json({ error: "Missing required fields for class schedule" });
  }

  const db = dbInstance.getData();
  const schedule_id = 'sch-' + Math.random().toString(36).substring(2, 9);
  const newSchedule: ClassSchedule = {
    schedule_id,
    class_id,
    type,
    day,
    start_time,
    end_time,
    assigned_room
  };

  db.class_schedules.push(newSchedule);
  dbInstance.writeData(db);
  res.status(201).json(newSchedule);
};
app.post('/api/classSchedule', handleClassSchedulePost);
app.post('/classSchedule', handleClassSchedulePost);


// 5. Enrollment Management

// POST enroll
const handleEnrollPost = (req: express.Request, res: express.Response) => {
  const { student_id, class_id } = req.body;
  if (!student_id || !class_id) {
    return res.status(400).json({ error: "student_id and class_id are required" });
  }

  const db = dbInstance.getData();
  
  // Prevent duplicate enrollment
  const alreadyEnrolled = db.enrolled_students.some(
    e => e.student_id === student_id && e.class_id === class_id
  );
  if (alreadyEnrolled) {
    return res.status(400).json({ error: "Student is already enrolled in this class" });
  }

  const enrollment_id = 'enr-' + Math.random().toString(36).substring(2, 9);
  const newEnrollment: EnrolledStudent = {
    enrollment_id,
    student_id,
    class_id,
    enrolled_at: new Date().toISOString()
  };

  db.enrolled_students.push(newEnrollment);
  dbInstance.writeData(db);
  res.status(201).json(newEnrollment);
};
app.post('/api/enroll', handleEnrollPost);
app.post('/enroll', handleEnrollPost);


// 6. Polymorphic / Dual Purpose Routing
// GET /class/:id -> Can mean either:
//   - GET /class/:class_id (returns students for that class_id) OR
//   - GET /class/:student_id (returns enrolled classes for that student_id)
// We resolve this polymorphically, keeping client routing extremely resilient.
const handleClassByIdGet = (req: express.Request, res: express.Response) => {
  const { id } = req.params;
  const db = dbInstance.getData();
  
  // Look up if id matches a user which is a student
  const student = db.users.find(u => u.user_id === id && u.role === 'Student');
  if (student) {
    // Return enrolled classes for this student
    const studentEnrollments = db.enrolled_students.filter(e => e.student_id === id);
    const studentClasses = studentEnrollments.map(e => {
      const cls = db.classes.find(c => c.class_id === e.class_id);
      if (!cls) return null;
      const section = db.sections.find(s => s.section_id === cls.section_id);
      const subject = db.subjects.find(sub => sub.subject_id === cls.subject_id);
      const teacher = db.users.find(u => u.user_id === cls.teacher_id);
      return {
        class_id: cls.class_id,
        semester: cls.semester,
        section_id: cls.section_id,
        section_name: section?.section_name || 'N/A',
        year_level: section?.year_level || 'N/A',
        subject_id: cls.subject_id,
        subject_code: subject?.subject_code || 'N/A',
        subject_name: subject?.subject_name || 'N/A',
        description: subject?.description || '',
        teacher_name: teacher ? `${teacher.firstname} ${teacher.lastname}` : 'N/A',
        teacher_email: teacher?.email || '',
        enrolled_at: e.enrolled_at
      };
    }).filter(Boolean);
    
    return res.json(studentClasses);
  }

  // Otherwise, treat as class_id: return all students enrolled in this class
  const classObj = db.classes.find(c => c.class_id === id);
  if (classObj) {
    const classEnrollments = db.enrolled_students.filter(e => e.class_id === id);
    const enrolledStudentsDetails = classEnrollments.map(e => {
      const studentDetails = db.users.find(u => u.user_id === e.student_id);
      return {
        enrollment_id: e.enrollment_id,
        student_id: e.student_id,
        class_id: e.class_id,
        enrolled_at: e.enrolled_at,
        firstname: studentDetails?.firstname || 'N/A',
        lastname: studentDetails?.lastname || 'N/A',
        email: studentDetails?.email || 'N/A'
      };
    });
    return res.json(enrolledStudentsDetails);
  }

  // If match not found, return empty array rather than erroring to avoid crashes
  return res.json([]);
};

app.get('/api/class/:id', handleClassByIdGet);
app.get('/class/:id', handleClassByIdGet);


// GET /classSchedule/:student_id: View Class Schedule for Student
// We can also let it return schedule by class_id if a user requests it!
const handleClassScheduleByIdGet = (req: express.Request, res: express.Response) => {
  const { id } = req.params;
  const db = dbInstance.getData();

  // If the ID matches a student ID
  const isStudent = db.users.some(u => u.user_id === id && u.role === 'Student');
  if (isStudent) {
    const enrolledClassIds = db.enrolled_students
      .filter(e => e.student_id === id)
      .map(e => e.class_id);

    const schedules = db.class_schedules
      .filter(sch => enrolledClassIds.includes(sch.class_id))
      .map(sch => {
        const cls = db.classes.find(c => c.class_id === sch.class_id);
        const subject = cls ? db.subjects.find(sub => sub.subject_id === cls.subject_id) : null;
        const section = cls ? db.sections.find(s => s.section_id === cls.section_id) : null;
        return {
          ...sch,
          semester: cls?.semester || 'N/A',
          section_name: section?.section_name || 'N/A',
          subject_code: subject?.subject_code || 'N/A',
          subject_name: subject?.subject_name || 'N/A'
        };
      });
    return res.json(schedules);
  }

  // Check if it is a Class ID directly
  const schedulesByClass = db.class_schedules
    .filter(sch => sch.class_id === id)
    .map(sch => {
      const cls = db.classes.find(c => c.class_id === sch.class_id);
      const subject = cls ? db.subjects.find(sub => sub.subject_id === cls.subject_id) : null;
      return {
        ...sch,
        semester: cls?.semester || 'N/A',
        subject_code: subject?.subject_code || 'N/A',
        subject_name: subject?.subject_name || 'N/A'
      };
    });
  
  return res.json(schedulesByClass);
};

app.get('/api/classSchedule/:id', handleClassScheduleByIdGet);
app.get('/classSchedule/:id', handleClassScheduleByIdGet);


// GET /attendance/:student_id: View attendance record for user/student
// Let's support both spelling variants (`attendance` and `attendace`!)
const handleAttendanceByIdGet = (req: express.Request, res: express.Response) => {
  const { student_id } = req.params;
  const db = dbInstance.getData();

  // Filter attendance records by student_id
  const studentAttendance = db.attendance
    .filter(att => att.student_id === student_id)
    .map(att => {
      const cls = db.classes.find(c => c.class_id === att.class_id);
      const subject = cls ? db.subjects.find(sub => sub.subject_id === cls.subject_id) : null;
      const section = cls ? db.sections.find(s => s.section_id === cls.section_id) : null;
      return {
        ...att,
        subject_code: subject?.subject_code || 'N/A',
        subject_name: subject?.subject_name || 'N/A',
        section_name: section?.section_name || 'N/A'
      };
    });

  res.json(studentAttendance);
};

app.get('/api/attendance/:student_id', handleAttendanceByIdGet);
app.get('/api/attendace/:student_id', handleAttendanceByIdGet);
app.get('/attendance/:student_id', handleAttendanceByIdGet);
app.get('/attendace/:student_id', handleAttendanceByIdGet);

// Auxiliary endpoint: GET all attendance (useful for teachers / aggregate report generation)
const handleAttendanceAllGet = (req: express.Request, res: express.Response) => {
  const db = dbInstance.getData();
  const enrichedAttendance = db.attendance.map(att => {
    const student = db.users.find(u => u.user_id === att.student_id);
    const cls = db.classes.find(c => c.class_id === att.class_id);
    const subject = cls ? db.subjects.find(sub => sub.subject_id === cls.subject_id) : null;
    const section = cls ? db.sections.find(s => s.section_id === cls.section_id) : null;
    return {
      ...att,
      student_name: student ? `${student.firstname} ${student.lastname}` : 'N/A',
      student_email: student?.email || 'N/A',
      subject_code: subject?.subject_code || 'N/A',
      subject_name: subject?.subject_name || 'N/A',
      section_name: section?.section_name || 'N/A'
    };
  });
  res.json(enrichedAttendance);
};
app.get('/api/attendance', handleAttendanceAllGet);
app.get('/attendance', handleAttendanceAllGet);


// POST /submit: Submit student attendance
const handleSubmitAttendance = (req: express.Request, res: express.Response) => {
  const { student_id, class_id, status, submitted_at } = req.body;
  if (!student_id || !class_id || !status) {
    return res.status(400).json({ error: "student_id, class_id and status are required" });
  }

  const db = dbInstance.getData();
  
  // Format check
  const validatedStatus = (status === 'Present' || status === 'Absent' || status === 'Late') ? status : 'Present';

  const attendance_id = 'att-' + Math.random().toString(36).substring(2, 9);
  const newAttendance: Attendance = {
    attendance_id,
    student_id,
    class_id,
    status: validatedStatus,
    submitted_at: submitted_at || new Date().toISOString()
  };

  db.attendance.push(newAttendance);
  dbInstance.writeData(db);
  res.status(201).json(newAttendance);
};

app.post('/api/submit', handleSubmitAttendance);
app.post('/submit', handleSubmitAttendance);


// --- VITE MIDDLEWARE SETUP ---

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
